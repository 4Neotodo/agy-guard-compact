# agy-guard-compact 单测校验与验收报告

> 角色：W3 单测校验与验收员（`verifier` / 首轮返工 `verifier-r1` / 第二轮返工 `verifier-r2` / 第三轮返工 `verifier-r3` / 第四轮返工 `verifier-r4` / 第五轮返工 `verifier-r5` / 第六轮返工 `verifier-r6`）
> 分支：`agc-feat-win-port`
> 依据：`docs/DEVELOPMENT_PLAN.md`（v2.1）与 `docs/BRANCH_TASK_RULES.md`（v2）
> 验证环境：Windows 11，Python `3.13.7`（`C:\Python313\python.exe`），PowerShell `7.6.11`（`pwsh`），Windows PowerShell `5.1.26100.10248`（`powershell`），`agy` CLI `1.5.30`（本机未安装 Python 3.12；CI `.github/workflows/ci.yml` 矩阵已覆盖 Python `3.12` 与 `3.13`）
> 最新复验状态：**阶段 4 第六轮返工（针对 HEAD `c2a9c37` Codex R5A–R5E、无条件 Tripwire 兜底与 G2/G9 性能分离；最新代码基线 `afdd189`）全量复验通过** — 全量单测 **200 / 200 OK**（19 文件，`-W error::ResourceWarning` 0 failure / 0 error / 0 skipped / 0 warning / 0 `Exception ignored`），R5A–R5E 与 G2/G9 共 **6/6 严格先红后绿**，R1–R5 回归集按规则 2 & 规则 4 同步（日常 66 条命令中 **65/66** 严格 0B 零误报，仅 **#53 `psql -c "SELECT 'DROP TABLE users'"`** 按无条件规则 2 触发 `force_ask / A-TRIP`），30 条独立样本评估与 W1/W2 深度对抗审查均一次全绿（0 缺陷），G1–G7 全通过；空载独立 Native Host G9 验收基准（基线 `afdd189`，CI 硬预算 `400.0 ms` 未放宽）实测 **`[G9] verdict: PASS`**（`importtime` 仅 `31` 模块、`total_self=35.95 ms`、`agc=['agc', 'agc.guard', 'agc.guard.engine']`、`heavy=[]`，插件自身导入仅 `11.0 ms`；direct `python -I -B` `p50=98.1 ms / p95=148.7 ms` 低于本机 150 ms 目标与 CI 400 ms 硬预算；`cmd /s /c` `p50=263.5 ms / p95=331.2 ms` 通过 CI 400 ms 硬预算并如实注明 `[WARN > local target 180ms]`；同机同会话 A/B 对比 `c2a9c37` → `afdd189` 模块数 `-44.6%`、导入耗时 `-46.3%`、direct `p50 -45.1% / p95 -51.4%`，详见第 14 节）。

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

---

## 9. 阶段 4 首轮返工（针对 `fbc8407` Codex 17 项评审意见）独立复验报告

> 复验角色：独立验证员 `verifier-r1`（W3）
> 基线提交：`fbc8407`（10 提交落地后经 Codex 深度代码评审提出 `#1`–`#17` 共 17 项问题）
> 验证策略：**先红后绿**——在未修改的 `fbc8407` 上编写 `tests/test_rework_r1_regressions.py`（16 项精确回归用例），先实跑确认 **16/16 稳定 FAIL**（看板 `#15`），再在 W1（`guard-fix`）、W2（`compact-fix`）与协调者修复后执行全量转绿复验、对抗性绕过审查与 30×2 冷启动独立采样。

### 9.1 `#1`–`#17` 逐项先红后绿与修复核验矩阵

| 编号 | 级别 / 归属 | `fbc8407` 先红证据（修改前 FAIL） | 修复位置与核心修复摘要 | 回归测试方法与转绿结论 |
|---|---|---|---|---|
| **#1** | Blocker / W1 | `test_r1_01` 6/6 子用例全部 0 字节放行：`(Get-Content -Raw .env)`、`$val = gc .env; Write-Output $val`、`&'gc' .env`、`pwsh -c '(ri -r -fo C:\Outside)'`、`(git reset --hard)`、惰性 `call_mcp_tool` `apply_edits.verify='$v = gc .env'` | `agc/guard/lexer.py`、`agc/guard/engine.py`：剥离 PS 平衡外层括号与嵌套 `(...)` 递归展开、剥离赋值左侧前缀、拆分无空格 `&`/`.'cmd'` 调用符并解包静态拼接命令名 | `tests/test_rework_r1_regressions.py::TestReworkR1GuardRegressions::test_r1_01_ps_grouping_assign_call_operator_and_lazy_verify` — **FAIL → PASS** |
| **#2** | Blocker / W1 | `test_r1_02` 7/7 攻击子用例全部 0 字节放行：`FileSystem::C:\Outside`、`('C:\Outside')`、`@("C:\Outside")`、`-Pa:'.\dist','C:\Outside'`、`gc -Path:'.env','visible.txt'`、`-WhatIf:$flag`、`ri -r -fo (Get-Foo)` | `agc/guard/paths.py`、`agc/guard/lexer.py`、`agc/guard/rules_delete.py`、`agc/guard/rules_secret.py`：剥离 `FileSystem::` 前缀；解包 `(...)`/`@(...)` 静态字面量并对动态表达式强制 `A-UNRES`；冒号绑定参数逐目标拆分；`-WhatIf` 仅对字面量 `-WhatIf`/`-WhatIf:$true` 豁免 | `test_r1_02_ps_provider_prefix_paren_array_colon_and_dynamic_whatif`（含字面量 `-WhatIf`/`-WhatIf:$true` 反例保持放行） — **FAIL → PASS** |
| **#3** | Blocker / W1 | `test_r1_03` 8/8 子用例全部 0 字节放行：`cd C:\Outside; cmd /c "rd /s /q sub"`、`pwsh -WorkingDirectory C:\Outside -Command 'ri -r -fo .\bin'`、`Start-Process -FilePath git -ArgumentList 'push --force origin topic'`、PS 裸 `rmdir`/`rd`/`del /s /q` 及未知目标 | `agc/guard/lexer.py`、`agc/guard/rules_delete.py`：外层 `after_cd` 透传进所有子 shell/包装器；识别 `pwsh -WorkingDirectory`/`-wd`（永不入安全根）；单字符串 `Start-Process -ArgumentList` 按子进程命令行拆解；PS 模式识别裸 cmd 风格 `/s` 递归删除 | `test_r1_03_after_cd_propagation_pwsh_wd_start_process_and_ps_cmd_delete` — **FAIL → PASS** |
| **#4** | Blocker / W1 | `test_r1_04` 4/4 子用例全部 0 字节放行：`--cwd C:\Outside` + 子相对 `cwd` 丢弃父 `cwd`、`--stdin` 未判 `A-UNCHK`、`--cli edit --from-file tmp.json [--verify 'gc .env']` 未识别（二审再捕获 `--from-file`/`--stdin` + 良性 `--json` 绕过并闭环） | `agc/guard/lexer.py`：分层 `_combine_cwd` 保留父 `cwd`；支持 `edit`/`apply_edits` 别名与 `--verify`；显式 `--from-file`/`--file`/`--stdin` 或隐式管道 stdin 均记 `A-UNCHK`（与 `--json`/`--verify` 取最严） | `test_r1_04_agy_fast_cli_nested_cwd_stdin_and_edit_from_file`（6/6 子用例） — **FAIL → PASS** |
| **#5** | Blocker / W1 | `test_r1_05` 4/4 引号选项全部 0 字节放行：`bash -c 'rm "-rf" /outside'`、`git push "--force"`、`git push '-f'`、`docker compose down "-v"` | `agc/guard/rules_delete.py`、`agc/guard/rules_vcs_sql.py`、`agc/guard/rules_secret.py`：外部程序按去引号后的 `tok.value` 匹配选项，保留 `--` 选项结束语义 | `test_r1_05_quoted_flags_and_dashdash_semantics`（含 `git push origin -- --force` 反例放行） — **FAIL → PASS** |
| **#6** | Blocker / W2 | `test_r1_06` 无 baseline 仅有历史回复+旧 CHECKPOINT 时返回 `rc=0`、`verification='tail_checkpoint_verified'`、`enabled=True` | `agc/compact/admin.py`：彻底移除 `tail_checkpoint_verified` 兜底（生产路径 0 命中）；`record-baseline` + `enable-channel` 强绑定 `host`/`appDir`/`storeRoot`/`cid`/`agyVersion`/`lsVersion` + 基线偏移与前缀 SHA-256；启用后立即标记 `consumed=True` 禁止二次或跨版本复用 | `test_r1_06_admin_enable_channel_requires_strict_one_time_baseline`（覆盖无 baseline、一次性消费、跨版本 `test-v1`→`test-v2`、跨 host、跨 storeRoot） — **FAIL → PASS** |
| **#7** | Blocker / W2 | `test_r1_07` 3/3 异常增量（损坏 JSON 行、无 `step_index` `PLANNER_RESPONSE` 后跟 `CHECKPOINT`、更长但不含原基线前缀的新文件替换）全部误判 `status='ok'` 且 `disabled=False` | `agc/compact/store.py`、`agc/compact/channels.py`、`agc/compact/stop_hook.py`：新增 `compute_file_prefix_sha256` 与基线偏移严格逐行解析 `_parse_strict_delta_lines`，校验截断/前缀哈希/损坏行/无 `step_index`/步号倒退；`prompt_sent` 后任一异常均转 `unresolved` + 立即停用通道 | `test_r1_07_store_and_channels_strict_delta_validation`（3/3 场景均转 `unresolved` + `disabled=True`） — **FAIL → PASS** |
| **#8** | Blocker / W2 | `test_r1_08` 超过 `AGC_JOB_TTL_SEC`（601s）的过期 job 在 `worker` 中仍调用 1 次 `session/prompt`；`session/load` 期间追加新 `USER_INPUT` 无发送前复核 | `agc/compact/worker.py`、`agc/compact/scan.py`、`agc/compact/channels.py`：`worker` 严格校验 job 字段与 `AGC_JOB_TTL_SEC`；`channels.py` 在 `session/load` 后、写 `prompt_sent` 前强制校验 transcript 基线未变并回调锁内 `pre_prompt_recheck`，变化则清 `inFlight` 放弃发送 | `test_r1_08_worker_ttl_and_pre_prompt_recheck_during_load`（过期 job 与 `session/load` 续聊均 0 次调用 `session/prompt`） — **FAIL → PASS** |
| **#9** | Blocker / W2 | `test_r1_09` 追加 200 条 `pending_manual` 裁剪直接抹除早先 `ok` 记录；`resolved` 1s 内同 step 放行；空/缺 `channelHealth` 自动补全 `disabled=False` | `agc/compact/state.py`、`agc/compact/channels.py`、`agc/compact/admin.py`：新增独立 `state['dedup']` 表不受 `compacted` 200 条裁剪影响；分层裁剪优先保留 `unresolved`/`ok`/`resolved`；`pending_manual`/`skip_cwd` 不得覆写既有 `ok`/`unresolved`/`resolved`；`resolved` 保留去重与冷却；缺失/空 `channelHealth` 抛 `StateCorruptError` 按事故停用 | `test_r1_09_state_pruning_resolved_cooldown_and_corrupt_channel_health`（3/3 子场景） — **FAIL → PASS** |
| **#10** | Major / W1 | `test_r1_10` 模拟 `GetDriveTypeW('Z:\\')=4` 时 `Z:\shared\repo` 仍收入 `safe_roots` 且可能触发文件系统 I/O | `agc/guard/paths.py`：在任何 `lexists`/`realpath` 前懒调 `ctypes.windll.kernel32.GetDriveTypeW` 识别 `DRIVE_REMOTE == 4`，剔除映射盘安全根，直接判 `D-OUT`（盘符根 `D-CRIT`）且对 `Z:` 零 I/O | `test_r1_10_mapped_network_drive_excluded_and_zero_io`、`test_guard_delete.py::test_workspace_on_mapped_network_drive_excluded_and_zero_io` — **FAIL → PASS** |
| **#11** | Major / W1 | `test_r1_11` 4/4 失败：`type .env>out.txt` 与 `DROP /*comment*/ TABLE tmp` 漏放；`echo '[IO.File]::ReadAllText(".env")'` 与 `# [IO.File]::ReadAllText(".env")` 误报 `D-SECRET` | `agc/guard/lexer.py`、`agc/guard/rules_secret.py`、`agc/guard/rules_vcs_sql.py`：cmd/PS/POSIX 词法分离输出重定向；SQL 上下文剥离 `/*...*/`（含嵌套与 `/*!...*/` 解包）及 `--` 注释；PS 表达式扫描跳过单/双引号字面量与 `#`/`<#...#>` 注释 | `test_r1_11_cmd_redirection_sql_comments_and_ps_literal_comment_false_positives`（4/4 子用例） — **FAIL → PASS** |
| **#12** | Major / W2 | `test_r1_12` 已过期 deadline 仍先调用 `_send_json`（`call_count=1`）；`session/load` 后到期误转 `prompt_sent`/`unresolved`；阻塞 `stdin.write` 无超时控制 | `agc/compact/channels.py`：每次 `request` 及写 `prompt_sent` 前检查剩余 deadline，已到期绝不调用 `_send_json` 且保持 `pre_prompt`；`_send_json` 采用独立写线程与响应读取共享同一单调时钟 deadline，超时终止子进程树并关闭 stdin 解除阻塞 | `test_r1_12_channels_deadline_pre_send_and_blocking_stdin`（3/3 子场景，0.2s deadline 下阻塞写及时超时不挂死） — **FAIL → PASS** |
| **#13** | Major / W2 | `test_r1_13` JSON-RPC error 中 `FAKE_SENTINEL` 原样泄露入 `state.json` `detail`、`channelHealth.reason` 与 `admin.py status` | `agc/compact/channels.py`、`agc/compact/admin.py`：白名单脱敏 `sanitize_error_reason`，丢弃 RPC `error.message`/`data` 与 stderr 原文，仅保留安全错误类别、阶段与数字错误码（如 `code=-32099`） | `test_r1_13_channels_and_admin_error_sanitization`（`pre_prompt` + `prompt_sent` + `admin.py status` 零泄露） — **FAIL → PASS** |
| **#14** | Major / W2 | `test_r1_14` 非测试模式 `AGC_TEST_MODE=0` 下仍读取 `AGC_LS_VERSION='9.9.9'`；`channels.json` `host`/`appDir`/`verifiedAt` 异常未拒启（二审再捕获 `dict(os.environ)` 大写 `PROGRAMFILES` 漏检并闭环） | `agc/compact/discover.py`、`agc/compact/channels.py`、`agc/compact/admin.py`：`AGC_LS_VERSION` 仅在 `AGC_TEST_MODE=1` 生效；非测试模式经 `ctypes` `version.dll` 纯只读读取 PE 版本（大小写无关解析 `LOCALAPPDATA`/`PROGRAMFILES`/`PROGRAMFILES(X86)`，绝不执行 `language_server.exe`）；桌面端缺版本保持 `pending_manual`；严格校验 `host`/`appDir`/`verifiedAt`/`expectedDeltaTypes` | `test_r1_14_ls_version_prod_env_ignore_and_channels_binding_validation`、`test_compact_store.py::test_strict_delta_continuity_and_pe_version_readonly` — **FAIL → PASS** |
| **#15** | Major / 协调者 | `test_r1_15` 提取 `.github/workflows/ci.yml` G7 脚本在 `pwsh -NoProfile` 干净仓库下退出码 `1`（`git grep` 未命中置 `$LASTEXITCODE=1` 且缺 `exit 0`） | `.github/workflows/ci.yml:61-68`：保存 `$rc = $LASTEXITCODE`，`$rc -eq 0` 抛残留错，`$rc -ne 1` 抛 grep 错，正常未命中显式 `exit 0` | `test_r1_15_ci_g7_residue_scan_exits_zero_on_clean_repo` + 对抗三分支实测（干净 `rc=0`、含 `fcntl` `rc=1`、非 git 目录 `rc=1`） — **FAIL → PASS** |
| **#16** | Major / W2 | `test_r1_16` 孤立复制 `worker.py`（无 `agc` 包）运行时 `rc=1` 且 stderr 输出 `Traceback` / `ModuleNotFoundError` | `agc/compact/worker.py`：顶层仅导标准库，`sys.path` 自举、`agc.*` 懒导入、执行与日志清理全包在 `try/except BaseException:` 中，有日志则记日志否则静默，恒退出 `0` 且无 traceback | `test_r1_16_worker_standalone_failopen_when_agc_unimportable`（覆盖无 `agc` 目录与损坏 `agc/__init__.py` 两场景） — **FAIL → PASS** |
| **#17** | Minor / W1 | `fbc8407` 沙箱冷启动直接路径 p95=153.5ms、进程内耗时 16.74ms，且 `test_guard_contract.py` 仅对 `cmd /s /c` 测 1 次未统计 30 次 p50/p95 | `agc/guard/engine.py`、`agc/guard/lexer.py`、`tests/test_guard_contract.py`：新增可证明安全简单命令零副作用快路径与全量懒加载（`git status` 仅加载 `agc.guard.engine`）；单测改为双路径各 30 次并如实打印 min/p50/p95/max 与预算对照 | `test_guard_contract.py::test_hot_path_import_whitelist`、`test_cold_start_30_samples_p50_p95` + W3 独立 30×2 基准（详见 9.4 节） — **PASS（附诚实沙箱长尾披露）** |

### 9.2 首轮返工深度对抗审查补充发现与闭环（2 处）

在 `#1`–`#16` 初次转绿后，`verifier-r1` 对全部修改代码执行了 63+ 项对抗绕过测试（重点覆盖 `engine.py` 新增快路径、`lexer.py` 展开、`discover.py` Windows 环境变量与 `state.py` 独立去重表）：
- **`engine.py` 快路径对抗核验结论**：确认不存在绕过——`_UNSAFE_FAST_CHARS` 拦住全部元字符（`;|&<>(){}` 反引号 `$%^` 换行引号 `=:@#[]~`），拒绝含 `/`/`\` 或 `.` 的命令名，仅放行不在 `_ALL_INTERESTING_CMDS` 内的简单命令或无 `-` 全局选项且子命令非 `push`/`reset`/`clean`/`checkout`/`restore` 的 `git` 命令。
- **新发现并闭环的 2 处真实残余缺陷**（看板 `#21` → `#22`/`#23`）：

| 编号 | 归属 | 看板闭环 | 缺陷位置与根因 | 修复与复验结果 |
|---|---|---|---|---|
| **R1-D1** | W1 (`guard-fix`) | `#21` → `#23` | `agc/guard/lexer.py` L2025-2028（`_try_expand_agy_fast_cli`）：`if saw_from_file and not saw_json:` 与 `if saw_stdin and not saw_json:` 导致同时传入良性 `--json '{"commands":["echo ok"]}'` 时静默屏蔽 `--from-file bad.json` / `--stdin` 的 `A-UNCHK` 告警 | 移除 `and not saw_json` 限制，显式 `--from-file`/`--file`/`--stdin` 一律记 `A-UNCHK` 并与 `--json`/`--verify` 取最严；已在 `test_r1_04` 与 `test_guard_extract.py` 补全先红后绿回归（**已闭环**） |
| **R1-D2** | W2 (`compact-fix`) | `#21` → `#22` | `agc/compact/discover.py` L295（`get_desktop_ls_version`）：`for pf_key in ("ProgramFiles", "ProgramFiles(x86)"): env.get(pf_key)` 大小写敏感，而 Windows Python 中 `dict(os.environ)` 键名全大写（`PROGRAMFILES` / `PROGRAMFILES(X86)`），导致 `worker`/`scan`/`admin` 传入 `dict(os.environ)` 时永远漏检 `%ProgramFiles%\Antigravity\Antigravity.exe` | 新增 `_env_get_ci()` 对 `LOCALAPPDATA`/`ProgramFiles`/`ProgramFiles(x86)`/`PATH`/`USERPROFILE`/`HOME` 全部做大小写无关查找；已在 `test_r1_14` 与 `test_compact_store.py` 补全先红后绿回归（**已闭环**） |

### 9.3 首轮返工后全量门禁 G1–G7 与 110 用例统计

| 门禁 | 复验命令与范围 | 退出码 | 实测结果 | 结论 |
|---|---|---:|---|---|
| **G1 语法编译** | `python -B -m compileall -q agc hooks bin tests` | `0` | 0 语法错误 | **PASS** |
| **G2 全量单测** | `python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v` | `0` | **Ran 110 tests in 122.445s — OK**（较 `fbc8407` 88 例新增 **+22 例**；0 failure, 0 error, 0 ResourceWarning；全部测试类均通过 `test_manifest` 继承 `IsolatedTestCase` 校验） | **PASS** |
| **G3 清单 JSON** | `plugin.json` & `hooks.json` UTF-8-SIG 解析 | `0` | `manifest ok` | **PASS** |
| **G5 PS 7 & 5.1 AST** | `scripts\*.ps1`（4/4 纯 ASCII 脚本） | `0` | `ps7 ast ok` / `ps5 ast ok` | **PASS** |
| **G6 DryRun (PS 7 & 5.1)** | `Register-AgcIdleTask.ps1` & `Unregister-AgcIdleTask.ps1 -DryRun`（4/4） | `0` | `G6 ok`（零系统变更） | **PASS** |
| **G7 残留与 CI 脚本验证** | 等价 Python 扫描 36 个生产文件 + 直接提取 `.github/workflows/ci.yml` G7 脚本按 GitHub Actions `shell: pwsh` 语义运行三分支 | `0` | 36 文件 `residue_hits=0`、`tail_checkpoint_verified=0`；CI G7 脚本三分支：干净 `rc=0`、含 `fcntl` `rc=1`、非 git 错误 `rc=1` | **PASS** |

**14 个测试文件用例分布（共 110 用例）**：
- W1 护栏（39 例）：`test_guard_extract.py` (8)、`test_guard_delete.py` (13, +2)、`test_guard_secret.py` (6, +1)、`test_guard_vcs_sql.py` (7, +1)、`test_guard_contract.py` (5)
- W2 压缩与脚本（43 例）：`test_compact_store.py` (13, +1)、`test_compact_flow.py` (7)、`test_compact_channels.py` (9)、`test_compact_stop.py` (3)、`test_lock_state.py` (5, +1)、`test_ps_scripts.py` (6)
- W3 验证与首轮回归（28 例）：`test_manifest.py` (5)、`test_failopen_e2e.py` (7)、`test_rework_r1_regressions.py` (16, +16)

### 9.4 `#17` 冷启动 30×2 独立复测结果（诚实披露）

- **测量环境**：Windows 11 沙箱（AppContainer）内，Python `3.13.7`（`-I -B`），无并发任务干扰；payload 为标准 `run_command`（`git status`），每次均校验退出码 `0`、stdout 严格 `0` 字节、stderr 为空。
- **进程内热路径自身耗时**（优化前后对比）：从 `fbc8407` 的 **16.74 ms** 降至 **4.40 ms**（`import agc.guard.engine` **4.30 ms** + 快路径判定 **0.10 ms**），仅导入 `['agc', 'agc.guard', 'agc.guard.engine']`，未加载 `ctypes`/`base64`/`paths`/`lexer`/`extract`/`rules_*`。

| 采样来源与路径 | 采样数 | min | p50 | p95 | max | 预算对照（本机目标 150/180 ms；CI 预算 400 ms） |
|---|---:|---:|---:|---:|---:|---|
| W3 独立基准：空白基线 `python -I -B -c pass`（沙箱） | 30 | 35.2 ms | 55.0 ms | 77.9 ms | 80.9 ms | 参考基线（Python 进程冷启本身约 55–78 ms） |
| W3 独立基准：直接 `python -I -B hooks\pre_tool.py`（沙箱） | 30 | 59.9 ms | 85.1 ms | **107.6 ms** | 115.7 ms | 本机目标 ≤ 150 ms：**PASS**；CI ≤ 400 ms：**PASS**（较 `fbc8407` 153.5 ms 降幅 ~30%） |
| W3 独立基准：经 `cmd /s /c ""python" -I -B hooks\pre_tool.py"`（沙箱） | 30 | 91.8 ms | 147.7 ms | **248.6 ms** | 303.9 ms | CI ≤ 400 ms：**PASS**；本机目标 ≤ 180 ms：**p50 (147.7 ms) 达标，但 p95 (248.6 ms) 超本机 180 ms 目标**（沙箱 AppContainer 下双进程 `cmd.exe + python.exe` 存在 2–3 次长尾调度抖动，均值 159.1 ms） |
| 全量单测内 `test_guard_contract.py`：直接 `python -I -B`（沙箱） | 30 | 69.6 ms | 98.5 ms | **114.2 ms** | 122.8 ms | 本机目标 ≤ 150 ms：**PASS**；CI ≤ 400 ms：**PASS** |
| 全量单测内 `test_guard_contract.py`：经 `cmd /s /c`（沙箱） | 30 | 111.5 ms | 148.4 ms | **171.4 ms** | 227.2 ms | 本机目标 ≤ 180 ms：**PASS**；CI ≤ 400 ms：**PASS** |

> 诚实说明：护栏进程内自身开销已压缩至 **4.40 ms**，直接启动路径在所有采样中稳定远低于 150 ms 目标（p95 = 107.6–114.2 ms）；经 `cmd /s /c` 路径在全量单测采样中录得 p95 = 171.4 ms（低于 180 ms），但在独立基准与 W1 沙箱采样中曾因 Windows 沙箱双进程创建长尾出现 p95 = 187.2–248.6 ms（超过本机 180 ms 软目标，仍远低于 CI 400 ms 硬预算）。本报告保留原始预算线（150/180/400 ms）不做任何修改。

---

## 10. 阶段 4 第二轮返工（针对 `9e0397f` Codex F1–F15 与 `A-TRIP` 绊线）独立复验报告

> 复验角色：独立验证员 `verifier-r2`（W3）
> 基线提交：`9e0397f`（首轮返工合入后经 Codex 第二轮深度评审提出 **F1–F15** 共 15 项问题，并经协调者批准新增保守兜底绊线 **`A-TRIP`**）
> 验证策略：**严格先红后绿 + 深度对抗审计**——在未修改的 `9e0397f` 上编写 `tests/test_rework_r2_regressions.py`（初始 17 项，覆盖 F1–F15 与 `A-TRIP` 正反例），先实跑确认 **16/16 问题与 `A-TRIP` 正例稳定 FAIL**、0 ERROR、0 ResourceWarning，且 `test_r2_tripwire_no_false_positives` 7 类零误报反例通过（看板 `#27`）；随后在 W1（`guard-fix-r2`，`#34`）与 W2（`compact-fix-r2`，`#33`）落地修复后完成全绿复验、深度对抗深挖（再捕获并闭环 W1 4 处残余绕过，看板 `#36`–`#39`）与全量 G1–G7 门禁验证。

### 10.1 F1–F15 逐项先红证据、修复位置、回归测试名与转绿结果

| 编号 | 归属 | `9e0397f` 先红证据（修改前 FAIL） | 修复位置与核心修复摘要 | 回归测试方法与转绿结论 |
|---|---|---|---|---|
| **F1** | W1 | `test_r2_f01` 5/5 变体全部 0 字节放行：`return gc .env`、`return git reset --hard`、`return ri -r ..\outside`、`git status & git reset --hard`、`<# pre #> gc .env` | `agc/guard/lexer.py`：剥离 PS 语句前缀控制关键词（`return`/`throw`/`exit`）与多语句块控制流（`try/catch/finally`、`if`/`foreach`/`while`/`do`/`switch`）；将 PS7 后台运算符 `&` 作为语句分隔符；在词法与注释跳过中正确剥离 `<# ... #>` 块注释（含句首/句中/多行） | `tests/test_rework_r2_regressions.py::TestReworkR2GuardRegressions::test_r2_f01_ps_return_bg_ampersand_and_block_comment` — **FAIL → PASS** |
| **F2** | W1 | `test_r2_f02` 4/4 Unicode 变体全部 0 字节放行：`ri -r -fo ‘C:\Outside’`、`gc “.env”`、`ri –Recurse C:\Outside`、`gc\u00A0.env` | `agc/guard/lexer.py`：PS 词法器原生识别 Unicode 弯单引号（`‘`/`’`/`‚`/`‛`）、弯双引号（`“`/`”`/`„`/`‟`）、Unicode 破折号/减号（`–`/`—`/`―`/`−` 等，仅归一化参数前缀不破坏普通字符串字面量）与 NBSP/Unicode 空白分隔符 | `test_r2_f02_ps_unicode_quotes_dashes_and_nbsp`（同时确认普通字符串字面量含弯引号/en-dash/NBSP 保持 0 字节放行） — **FAIL → PASS** |
| **F3** | W1 | `test_r2_f03` 4/4 子用例全部 0 字节放行：`Start-Process git -ArgumentList 'push --force','origin','topic'`、`cmd /c "if exist C:\Outside rd /s /q C:\Outside"`、`cmd /c "for /d %i in (C:\Outside\*) do rd /s /q %i"`、`cmd /c "if %DYNAMIC_COND%"` | `agc/guard/lexer.py`、`agc/guard/rules_delete.py`：`Start-Process -ArgumentList` 逗号数组按元素拼接后按子命令二次词法拆解；支持 cmd `if [not] exist / == / errorlevel / defined ... [else ...]` 与 `for [/d /f /l /r] ... do ...` 展开（动态循环变量 `%i` 判 `A-UNRES`，不可可靠解析的 `if`/`for` 判 `A-UNCHK`） | `test_r2_f03_start_process_arglist_and_cmd_if_for_control_flow` — **FAIL → PASS** |
| **F4** | W1 | `test_r2_f04` 2/2 子用例全部 0 字节放行：`node mcp-server.mjs --cli " check " "gc .env"` 与 `--cli check --json '<65 条 git status>'` | `agc/guard/lexer.py`、`agc/guard/extract.py`：对 `--cli` 子命令名执行 `.strip().lower()` 后匹配；将 `--json` 与 MCP `run_checks` 批量命令上限统一强制为 64 条，超限返回 `force_ask / A-UNCHK` | `test_r2_f04_agy_fast_cli_whitespace_subcmd_and_batch_limit` — **FAIL → PASS** |
| **F5** | W1 | `test_r2_f05` 2/3 失败：`git push "--signed" "--force" origin topic` 与 `git push --signed --force origin topic` 误 0 字节放行（裸 `--signed` 吞掉后一项 `--force`） | `agc/guard/rules_vcs_sql.py`：将 `--signed` 从必带独立值的选项集合移除（仅识别 `--signed=<val>`，裸 `--signed` 不再吞下一参数） | `test_r2_f05_git_push_bare_signed_does_not_swallow_force`（覆盖带引号/无引号裸 `--signed` 与 `--signed=if-asked`） — **FAIL → PASS** |
| **F6** | W2 | `test_r2_f06` 旧 `fbc8407` 形态 `channels.json`（缺失 `storeRoot`/`baselineStepIndex`/`baselineFileSize`/`baselinePrefixSha256`/`baselineConsumed`/`verification` 等字段）误判 `acp` 并触发 1 次 `session/prompt` | `agc/compact/channels.py`、`agc/compact/admin.py`：`resolve_channel_eligibility` 强制校验全部新版 M1 核验与基线绑定字段（含 `verification == "baseline_delta_verified"`、`baselineConsumed is True`、64 位合法 hex `baselinePrefixSha256`、`storeRoot` 匹配），缺失或畸形一律降级 `pending_manual` 并允许重做 M1 | `tests/test_rework_r2_regressions.py::TestReworkR2CompactRegressions::test_r2_f06_legacy_channels_record_downgraded_to_pending_manual` — **FAIL → PASS** |
| **F7** | W2 | `test_r2_f07` 4/4 失败：基线后增量乱序（5→4）或重复（2→2）`step_index` 时，`admin.py enable-channel` 误返 `rc=0`/`ok=True`，`channels` 事务误记 `status='ok'` 且未停用通道 | `agc/compact/store.py`：`_parse_strict_delta_lines` 强制校验后基线增量步号严格递增（`step_index > prev_step_index`，拒绝倒退、重复、负数与布尔值）；`admin.py` 拒启、`channels.py` 在 `prompt_sent` 后转 `unresolved` 并停用通道 | `test_r2_f07_delta_out_of_order_and_duplicate_step_index_rejected` — **FAIL → PASS** |
| **F8** | W2 | `test_r2_f08` 首次续聊检查后、`analyze_transcript` 前追加 step 4 `USER_INPUT` + step 5 `DONE` `PLANNER_RESPONSE`（旧 SQLite 仍 `IDLE`），worker 重设基线至 step 5 并误发 1 次 `session/prompt` | `agc/compact/worker.py`、`agc/compact/store.py`：新增 `verify_job_matches_transcript` 在最终分析与事务执行前对照原始 Stop job 的 `(lastStepIndex, fileSize, prefixSha256)` 复核，检测到任何增长/变化立即中止，绝不重设基线 | `test_r2_f08_worker_rechecks_original_job_baseline_against_continuation_race` — **FAIL → PASS** |
| **F9** | W2 | `test_r2_f09` 10/10 子场景（worker + scan 各覆盖跨会话 `transcriptPath` A→B、未来 `stopTs=now+300`、`NaN`/`Infinity`、`lastStepIndex=300` 对实际 3）全部误发 `session/prompt` | `agc/compact/store.py`、`agc/compact/worker.py`、`agc/compact/scan.py`：新增 `validate_stop_job_snapshot` 与 `verify_job_matches_transcript`，强制校验 `cid` 规范性、`(storeRoot, appDir, cid)` 与 `transcriptPath` 规范绑定、有限且 `<= now` 的 `stopTs`、以及文件真实最大 step/size/SHA 一致性，worker 与 scan 兜底统一执行 | `test_r2_f09_worker_and_scan_reject_invalid_job_snapshots` — **FAIL → PASS** |
| **F10** | W2 | `test_r2_f10` 同一 `cid` 连续 33 次成功（step 3..35）后重载并过冷却期，最早 step 3 因旧 32 元素历史窗口被挤出，不再阻断并误发 1 次 `session/prompt` | `agc/compact/state.py`、`agc/compact/channels.py`：在 `state['dedup'][key]` 引入单调高水位 `maxCompletedStepIndex`（并兼容旧 `completedSteps`），任何 `<= maxCompletedStepIndex` 的历史步号永久去重阻断，更高步号（如 step 36）过冷却期后仍可正常发送 | `test_r2_f10_dedup_persists_beyond_32_compactions_forever` — **FAIL → PASS** |
| **F11** | W2 | `test_r2_f11` 4/4 损坏 `state.json` 场景（`compacted[key]="broken"`、`dedup.lastStepIndex="3"`、`dedup.completedSteps=["3"]`、`dedup.attemptedAt="bogus"`）均被静默忽略并触发 `session/prompt` | `agc/compact/state.py`：收紧 `load_state` 字段类型与有限数值校验（含 `compacted`、`dedup`、`inFlight`、`channelHealth`，拒绝字符串/布尔充整型与 `NaN`/`Inf`），任一异常即抛 `StateCorruptError` 按事故停用全部通道且不重建 `state.json` | `test_r2_f11_corrupt_state_fields_treated_as_incident_and_disable_channel` — **FAIL → PASS** |
| **F12** | W1 | `test_r2_f12` 模拟 `GetDriveTypeW('Z:\\')` 返回 `0`（`DRIVE_UNKNOWN`）或抛 `OSError` 时，对 `Z:` 执行 `lexists`/`realpath` 并 0 字节放行删除 | `agc/guard/paths.py`：将驱盘类型判断改为严格本地白名单（仅 `DRIVE_FIXED=3`、`DRIVE_REMOVABLE=2`、`DRIVE_RAMDISK=6` 允许入安全根与触盘）；`0`/`1`/`4`/`5` 或查询异常一律剔除安全根、零文件系统 I/O 且阻断（`D-OUT`/`A-UNRES`） | `test_r2_f12_unknown_or_error_drive_type_zero_io_and_blocked` — **FAIL → PASS** |
| **F13** | W2 | `test_r2_f13` 模拟 `json.dumps` 耗时 40ms 而剩余 deadline 10ms（及写线程延迟超过 deadline）时，`stdin.write` 被调用 1 次（超时后仍落盘） | `agc/compact/channels.py`：`_send_json` 在 `json.dumps` 编码完成后立即复检 deadline，并在写线程执行 `stdin.write` 前再次检查 `deadline` 与取消事件，已到期零写入并抛 `AcpTimeoutError` | `test_r2_f13_send_json_rechecks_deadline_after_encode_and_zero_stdin_write` — **FAIL → PASS** |
| **F14** | W2 | `test_r2_f14` `Antigravity.exe` 保持 `1.0.0.0` 而 `resources\bin\language_server.exe` 升级至 `2.0.0.0`、缺失或版本不可读时，桌面端通道仍返回 `acp`（误回落壳程序版本） | `agc/compact/discover.py`、`agc/compact/channels.py`：`get_desktop_ls_version` 仅读取 `resources\bin\language_server.exe` 只读 PE 版本，移除回落至 `Antigravity.exe` 的逻辑；缺失/不可读返回 `None` 使桌面端退回 `pending_manual`，CLI 通道仍绑定 `agy.exe` 版本 | `test_r2_f14_desktop_channel_tracks_language_server_version_not_shell_only` — **FAIL → PASS** |
| **F15** | W1 | `test_r2_f15` `psql -c "SELECT 'DROP TABLE users'"` 与 `SELECT 'it''s not DROP TABLE users'` 误报 `force_ask / A-SQL` | `agc/guard/rules_vcs_sql.py`：`sanitize_sql_for_match` 掩蔽平衡的单引号 SQL 字符串字面量（支持 `''` 转义；对抗修复 R2-D2 中进一步遇 `\'` 反斜杠转义时 fail-safe 关闭掩蔽），真实 `DROP TABLE`/`SELECT 1; DROP TABLE` 仍命中 `A-SQL` | `test_r2_f15_sql_single_quoted_literal_passthrough_and_real_drop_hit` — **FAIL → PASS** |

### 10.2 `A-TRIP` 兜底绊线设计与冻结规则表偏离说明

> **对冻结设计文档（`docs/DEVELOPMENT_PLAN.md` §3.1 规则表）的显式偏离记录**：
> - `A-TRIP` 属于在阶段 4 第二轮返工中经协调者明确批准新增的**增补型保守兜底规则**（实现于新增模块 `agc/guard/tripwire.py`），**未修改**冻结文档 `docs/DEVELOPMENT_PLAN.md` 与 `docs/BRANCH_TASK_RULES.md`。
> - **安全不变式**：
>   1. **懒加载与热路径零负担**：仅当所有精确规则（§3.1 全部 12 条规则）均返回 `None`（0 字节放行）后，才在 `engine.py` 懒导入并调用 `agc.guard.tripwire`；`git status` 等快路径命令零导入 `tripwire.py`（`sys.modules` 仅含 `['agc', 'agc.guard', 'agc.guard.engine']`）；`tripwire.py` 仅导入标准库 `re` 与 `agc.guard.lexer`，零禁导模块。
>   2. **永不产出 `deny`**：`A-TRIP` 严格仅输出 `force_ask`（reason 格式 `[agy-guard-compact] A-TRIP cmd#N: ...`，绝不回显命令原文/凭据/路径），绝不升级为 `deny`。
>   3. **精确规则绝对优先**：凡精确规则已命中 `D-SECRET`/`D-OUT`/`D-CRIT`/`D-DISK`/`A-*`，均保持精确规则判定，`A-TRIP` 永不降级或覆盖精确规则。

**`A-TRIP` 5 类危险意图词对正例与精确优先级核验（`test_r2_tripwire_true_positives` — FAIL → PASS）**：

| 类别 | 代表用例 | `9e0397f`（修改前） | 修复后实测结果 | 结论 |
|---|---|---|---|---|
| 精确规则优先 | `gc .env`、`ri -r -fo C:\Outside`、`try { gc .env } catch {}`、`if ($x) { ri -r -fo C:\Outside }`、`foreach ($i in 1) { git reset --hard }` | 后三项 0 字节放行 | 分别命中精确 `D-SECRET`、`D-OUT`、`D-SECRET`、`D-OUT`、`A-GITD`（不被 `A-TRIP` 降级） | **PASS** |
| Cat 1：读机密动词 + 机密路径 | `xrun gc .env`、`xrun cat id_rsa`、`xrun get-content cert.pem` | 0 字节放行 | 全部 `force_ask / A-TRIP`（非 `deny`） | **PASS** |
| Cat 2：递归删除动词 + 递归标志 | `xrun ri -r C:\Outside`、`xrun remove-item -Recurse C:\Outside`、`xrun rm -rf C:\Outside`、`xrun rd /s C:\Outside` | 0 字节放行 | 全部 `force_ask / A-TRIP`（非 `deny`） | **PASS** |
| Cat 3：`git` + `push` + force 标志 | `xrun git push --force origin feat`、`xrun git push -f origin feat`、`xrun git push --force-with-lease origin feat`、`xrun git push origin +HEAD:feat` | 0 字节放行 | 全部 `force_ask / A-TRIP`（非 `deny`） | **PASS** |
| Cat 4：`git reset --hard` / `git clean -f` | `xrun git reset --hard`、`xrun git clean -f`（及 `-fd`/`-xf`） | 0 字节放行 | 全部 `force_ask / A-TRIP`（非 `deny`） | **PASS** |
| Cat 5：SQL 客户端上下文 + `DROP`/`TRUNCATE` | `xrun psql -c "DROP TABLE users"`、`xrun mysql -e "TRUNCATE TABLE logs"`、`echo "DROP TABLE users" \| xrun psql` | 0 字节放行 | 全部 `force_ask / A-TRIP`（非 `deny`） | **PASS** |

**`A-TRIP` 7 类零误报反例核验（`test_r2_tripwire_no_false_positives` — 7/7 严格 0 字节 `None`）**：

| # | 零误报反例类别 | 实测命令 | 实测输出 | 结论 |
|---|---|---|---|---|
| 1 | 普通 git 只读查询 | `git status` | `None`（0 字节） | **PASS** |
| 2 | 普通 git 历史查看 | `git log` | `None`（0 字节） | **PASS** |
| 3 | 普通分支安全推送 | `git push origin feat` | `None`（0 字节） | **PASS** |
| 4 | 样例 `.env.example` 读取 | `cat .env.example`、`gc .env.example` | `None`（0 字节） | **PASS** |
| 5 | 工作区内安全递归清理 | `Remove-Item -Recurse -Force .\dist\*`、`rm -rf .\dist`、`ri -r -fo .\build` | `None`（0 字节） | **PASS** |
| 6 | 普通打印与含敏感字面量 `echo` | `echo 'text'`、`echo '[IO.File]::ReadAllText(".env")'` | `None`（0 字节） | **PASS** |
| 7 | 安全只读 SQL 查询 | `psql -c "SELECT 1"` | `None`（0 字节） | **PASS** |

### 10.3 第二轮深度对抗审查与补充缺陷闭环（4 处，全部闭环）

在 F1–F15 与 `A-TRIP` 初始 17/17 用例转绿后，`verifier-r2` 模拟 Codex 评审视角对 W1/W2 全部新增与修改代码进行了逐行精读与对抗攻击探测：
- **W2 对抗审查结论（0 缺陷）**：围绕 F6（逐个剔除 8 项必填 M1 字段）、F7（负/等基线/布尔 `step_index`）、F9（`cid` 路径穿越、小幅未来 `stopTs`、布尔字段、短 hash）、F11（`dedup: null`、布尔充整型、`NaN`/`Inf`）、F14（非测试模式 `PROGRAMFILES` 仅存 `Antigravity.exe`）执行 45+ 项边界探测，**发现 0 处缺陷**，并已固化为 `tests/test_rework_r2_regressions.py::TestReworkR2CompactRegressions::test_r2_adversarial_compact_boundary_hardening`。
- **R1 夹具对齐说明**：经协调者 `#31` 授权，同步更新 `tests/test_rework_r1_regressions.py` 中 3 处旧夹具以契合 F6（补全 `_make_enabled_channels` 新必填验证字段）、F8（`job_race` 补充 `prefixSha256`）与 F14（`test_r1_14` 改用 `resources\bin\language_server.exe` 桩文件），未放宽任何既有断言。
- **W1 对抗审查新发现并闭环的 4 处残余真实绕过**（看板 `#36` → `#37` → `#38` → `#39`，全部先红后绿固化于 `test_r2_adversarial_guard_edge_cases_and_bypasses` 与 W1 自有单测）：

| 编号 | 归属 | 看板闭环 | 缺陷位置与根因 | 复现与修复摘要 | 复验结论 |
|---|---|---|---|---|---|
| **R2-D1** | W1 (`guard-fix-r2`) | `#36` → `#37` | `agc/guard/tripwire.py`（`evaluate_plans`）：`agy-fast` 双壳模式下任一 plan 返回 `None` 即放行；`cmd` 不以 `;` 分段，将 `echo ok; xrun gc .env` 整体吞入首段 `echo` 返回 `None`，覆盖 `ps_plan` 的 `A-TRIP` 命中 | 复现：`call_mcp_tool` `agy-fast.run_checks` 下 `echo ok; xrun gc .env`、`git status; xrun git reset --hard`、`cat README.md; xrun rm -rf C:\Outside` 原先均 0 字节放行。改为逐段按壳层归因豁免，当 `cmd_plan` 吞并含未引 PS 控制符时绝不覆盖 `ps_plan` 命中，同时保持安全双壳工作区删除 0 字节放行 | **已闭环（FAIL → PASS）** |
| **R2-D2** | W1 (`guard-fix-r2`) | `#36` → `#37` | `agc/guard/rules_vcs_sql.py`（`sanitize_sql_for_match`）与 `agc/guard/tripwire.py`（`_sanitize_sql`）：单引号掩蔽仅认 `''` 忽略 `\'`，在 MySQL 默认模式及 PostgreSQL `E'...'` 中将 `\''` 误判为双单引号转义，掩蔽其后真实执行的 `; DROP TABLE users` | 复现：`mysql -e "SELECT 'a\''; DROP TABLE users -- '"`、`mysql -e "SELECT 'a\''; DROP TABLE users; SELECT 'b'"`、`psql -c "SELECT E'a\''; DROP TABLE users -- '"`、`xrun mysql -e "SELECT 'a\''; DROP TABLE users -- '"` 原先均 0 字节放行。当 SQL 文本出现 `\'` 时 fail-safe 关闭单引号字面量掩蔽；无 `\'` 的安全字面量保持 0 字节放行 | **已闭环（FAIL → PASS）** |
| **R2-D3** | W1 (`guard-fix-r2`) | `#36` → `#37` | `agc/guard/tripwire.py`（`evaluate_plan` / `_check_cat5_sql`）：上游 `echo` 段被跳过，下游未知包装 SQL 客户端未检查 `seg.has_pipe_in` / `seg.prev_raw` | 复现：`echo "DROP TABLE users" \| xrun psql` 原先 0 字节放行。在 `_check_cat5_sql` 纳入 `_extract_piped_sql_payload(prev_raw, shell)` 检查，同时确保 `echo "SELECT 1" \| xrun psql` 与 `echo "SELECT 'DROP TABLE users'" \| xrun psql` 保持 0 字节 | **已闭环（FAIL → PASS）** |
| **R2-D4** | W1 (`guard-fix-r2`) | `#38` → `#39` | `agc/guard/tripwire.py`（`_ps_plan_excuses_cmd_hit`）：在 `#37` 补丁中仅比较 `len(cmd_plan.segments) > len(ps_plan.segments)`，尾部拼 `; echo b` 或 `; Remove-Item ...` 可配平两壳段数（2==2）并命中 `_has_cmd_unquoted_ps_syntax` 错误豁免 `cmd` 从 PS 单引号内切出的可执行段 | 复现：`agy-fast.run_checks` 下 `echo 'a & xrun gc .env '; echo b` 与 `echo 'a & xrun gc .env '; Remove-Item -Recurse -Force .\dist\*` 原先 0 字节放行。新增 `_cmd_plan_split_inside_ps_single_quote`（检测 PS 各类单引号奇偶切段）+ 分号前前缀复检 + PS 专属删除词同段校验，同时保留 `echo 'a'; Remove-Item -Recurse -Force .\dist\*` 等 0 字节放行 | **已闭环（FAIL → PASS）** |

### 10.4 第二轮返工后全量单测统计、热路径与 G1–G7 门禁结果

| 门禁 | 复验命令与范围 | 退出码 | 实测结果 | 结论 |
|---|---|---:|---|---|
| **G1 语法编译** | `python -B -m compileall -q agc hooks bin tests` | `0` | 0 语法错误 | **PASS** |
| **G2 全量单测** | `python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v` | `0` | **Ran 138 tests in 129.683s — OK**（较 `9e0397f` 110 例新增 **+28 例**；0 failure, 0 error, 0 ResourceWarning；全部测试类均通过 `test_manifest` 继承 `IsolatedTestCase` 校验） | **PASS** |
| **G3 清单 JSON** | `plugin.json` & `hooks.json` 解析 | `0` | 两文件合法 JSON | **PASS** |
| **G4 宿主清单校验** | `& "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate . --strict` | `0` | `skills 0 · agents 0 · rules 0 · hooks 2 · mcpServers 0 · sidecars 0` / `✔ Validation passed` | **PASS** |
| **G5 PS 7 & 5.1 AST** | `scripts\*.ps1`（4/4 纯 ASCII 脚本） | `0` | `G5a_PWSH_OK` / `G5b_WINPS51_OK` | **PASS** |
| **G6 DryRun (PS 7 & 5.1)** | `Register-AgcIdleTask.ps1` & `Unregister-AgcIdleTask.ps1 -DryRun`（4/4） | `0` | 4/4 输出合法 JSON 计划，`"dryRun": true`、零系统变更 | **PASS** |
| **G7 生产路径残留扫描（Python 等价）** | 扫描 `agc/`、`hooks/`、`bin/`、`scripts/`、`plugin.json`、`hooks.json` 全部非 `__pycache__` 文件（37 文件，含新增 `agc/guard/tripwire.py`） | `0` | `G7 scanned=37 hits (0): []`（`fcntl`/`systemd`/`launchd`/`caveman`/`session-start`/`t3 thread`/`/usr/bin`/`.local/bin`/`immutable=1`/`tail_checkpoint_verified`/`TODO`/`FIXME`/`TBD`/`NotImplementedError`/`pass # stub` 全 0 命中） | **PASS** |
| **热路径导入与冷启动** | `python -I -B` 验证 `git status` 导入白名单 + `hooks\pre_tool.py` 30 次直接冷启动 | `0` | `sys.modules` 仅含 `['agc', 'agc.guard', 'agc.guard.engine']`，禁导与 `agc.guard.tripwire` 均为 `[]`；沙箱直接冷启动 n=30：`min=89.6ms, p50=114.4ms, p95=143.1ms, max=146.0ms`（满足本机 ≤150ms 与 CI ≤400ms 预算） | **PASS** |

**15 个测试文件用例分布（共 138 用例，较首轮 110 例新增 +28 例）**：
- **W1 护栏（44 例，+5）**：`test_guard_extract.py` (8)、`test_guard_delete.py` (15, +2)、`test_guard_secret.py` (7, +1)、`test_guard_vcs_sql.py` (8, +1)、`test_guard_contract.py` (6, +1)
- **W2 压缩与脚本（47 例，+4）**：`test_compact_store.py` (15, +2)、`test_compact_flow.py` (7)、`test_compact_channels.py` (10, +1)、`test_compact_stop.py` (3)、`test_lock_state.py` (6, +1)、`test_ps_scripts.py` (6)
- **W3 验证与回归（47 例，+19）**：`test_manifest.py` (5)、`test_failopen_e2e.py` (7)、`test_rework_r1_regressions.py` (16)、`test_rework_r2_regressions.py` (19, +19)

---

## 11. 阶段 4 第三轮返工（针对 `2177733` Codex N1–N10、`final_send_gate` 与静态证明豁免）独立复验报告

> 复验角色：独立验证员 `verifier-r3`（W3）
> 基线提交：`2177733`（第二轮返工合入后经 Codex 第三轮评审提出 **N1–N10** 共 10 项问题，并确立两条结构性原则：① 压缩全链路统一 `final_send_gate(job, ctx, now_fn)` 权威门控；② `A-TRIP` 严禁仅因动词/读取器名已知而豁免，仅在精确分析静态解析并逐一证明安全时才豁免）
> 验证策略：**严格先红后绿 + 深度对抗审计**——在未修改的 `2177733` 上新建 `tests/test_rework_r3_regressions.py`（初始 11 项：N1–N10 + 66 条日常命令零误报套件），先实跑确认 **10/10（N1–N10）全部稳定 FAIL**、**66/66 日常命令 0B PASS**、0 ERROR、0 ResourceWarning（看板 `#43`）；在 W1（`guard-fix-r3`，`#46`）与 W2（`compact-fix-r3`，`#48`）完成修复后开展深度对抗审查，新捕获并闭环 W1 3 处残余护栏绕过（`R3-ADV-G1`/`R3-ADV-G2`/`R3-ADV-G3`，看板 `#50` → `#51`），最终完成全量复验、G1–G7 门禁核查与独立安静态 30×2 冷启动基准复测。

### 11.1 N1–N10 逐项先红证据、修复位置、回归测试名与转绿结论

| 编号 | 归属 | `2177733` 先红证据（修改前 FAIL） | 修复位置与核心修复摘要 | 回归测试方法与转绿结论 |
|---|---|---|---|---|
| **N1** | W2 | `test_r3_n01` 5/5 失败：`admin.py record-baseline` 与 `enable-channel` 均接受绝对 IDE 路径 `<temp-gemini>\antigravity-ide\brain\not-cli` 为 CLI `cid` 且使 CLI 变为 `acp`；`channels.json` 篡改 `verifiedConversation="..\outside"` 仍返 `acp`；SQLite 插入绝对 IDE 路径为 `conversation_id` 后 `scan.run_scan` 触发 `loads=1, prompts=1` | `agc/compact/store.py`、`admin.py`、`channels.py`、`scan.py`、`worker.py`、`stop_hook.py`：强化 `is_valid_conversation_id`（拒绝分隔符/盘符/通配符/控制符/尾点/`..`）与 `is_transcript_within_store`（规范路径 + `os.path.realpath` 严格归属 `<storeRoot>\brain\<cid>\`）；全入口点（含 `record-baseline`/`enable-channel`/`resolve`/`status`/`resolve_channel_eligibility`/`final_send_gate`/`is_archived`）在任何路径拼接前强校验单段 `cid` | `tests/test_rework_r3_regressions.py::TestReworkR3CompactRegressions::test_r3_n01_single_segment_cid_validated_everywhere` — **FAIL → PASS** |
| **N2** | W2 | `test_r3_n02` 2/2 失败：批量扫描 2 个候选时，第 1 个候选发送成功后升级 `agy --version`（`1.5.30→2.0.0`）或桌面 `language_server.exe` PE 版本（`1.0.0.0→2.0.0.0`），因 `scan.py` 跨候选复用 `version_cache`，两场景均误发 `2` 次 `session/prompt` | `agc/compact/scan.py`、`channels.py`、`admin.py`：彻底取消跨候选 `version_cache`，在 `resolve_channel_eligibility` 与 `final_send_gate`（含 `pre_write_gate`）每次实时重读 `agy --version` 与桌面 `resources\bin\language_server.exe` PE 版本；第 2 个候选（及 `session/load` 期间升级场景）自动降级为 `pending_manual / agy_version_mismatch` 或 `ls_version_mismatch` 且 0 字节写入 | `test_r3_n02_per_candidate_fresh_version_check_no_batch_cache` — **FAIL → PASS** |
| **N3** | W2 | `test_r3_n03` 17 项断言失败：`inFlight`（`phase="prompt_sent"`，对应 step 3）缺失 `baselineLastStepIndex`/`appDir`/`startedAt` 或为 `""`/`None` 时，`load_state` 与 `recover_stale_in_flight` 未抛 `StateCorruptError`、恢复静默填 `lastStepIndex=0`、`scan` 未停用通道、`admin.py resolve` 误将伪造 step 0 标为 `resolved` | `agc/compact/state.py`、`channels.py`、`admin.py`、`scan.py`、`worker.py`：导出 `validate_in_flight` 强制校验合法单段 `cid`、标准非空 `appDir`、非空 `channel`、`phase ∈ {"pre_prompt","prompt_sent"}`、严格非负整型 `baselineLastStepIndex`、有限正数 `startedAt`；`load_state` 与 `recover_stale_in_flight` 先校验再变更，缺任一项即抛 `StateCorruptError` 并停用全部通道，绝不默认填 `0` | `test_r3_n03_inflight_missing_step_or_identity_is_corruption` — **FAIL → PASS** |
| **N4** | W1 | `test_r3_n04` 3/3 动态目标全部 0 字节放行：`gc (Join-Path . .env)`、`Get-Content -Path (Join-Path $PWD '.env')`、MCP `run_checks` `gc (Resolve-Path .env)`（因 `tripwire.py` 仅凭动词名在 `_PURE_READ_OR_SEARCH_CMDS` 内盲目豁免） | `agc/guard/lexer.py`、`rules_secret.py`、`rules_delete.py`、`rules_vcs_sql.py`、`engine.py`、`tripwire.py`：移除 `tripwire` 按动词/读取器名的盲目豁免；在 `CommandSegment` 新增 `verified_secret_safe`/`verified_delete_safe`/`verified_git_safe`/`verified_sql_safe`，仅当精确分析静态解析全部目标并逐一证明非机密/安全根内/确定干跑时才签署豁免，动态或未解析目标一律交 `A-TRIP` 兜底 | `tests/test_rework_r3_regressions.py::TestReworkR3GuardRegressions::test_r3_n04_tripwire_never_exempts_dynamic_or_unresolved_targets`（静态普通目标 `gc README.md`/`Get-Content .env.example` 保持 0B） — **FAIL → PASS** |
| **N5** | W1 | `test_r3_n05` 4/4 管道单引号 SQL 全部 0 字节放行：`'DROP TABLE t;' \| psql`、`'DROP TABLE t;' \| sqlite3`、`'TRUNCATE TABLE t;' \| xrun psql`、`apply_edits.verify` `'DROP TABLE t;' \| psql`（上游外层 PS 单引号未剥离即被 SQL 掩蔽吞成 `''`） | `agc/guard/rules_vcs_sql.py`、`tripwire.py`、`lexer.py`：导出并共享单一 `extract_piped_sql_payload` 与 `has_dangerous_sql`（`is` 同对象，消除两套漂移），在 SQL 掩蔽前先剥一层上游字符串表达式外层引号（含 PS 单引号 `''` 反转义、双引号、括号/静态 `+` 拼接、裸逗号数组、PS here-string 及 `echo`/`Write-Output`/`printf` 引号载荷） | `test_r3_n05_piped_single_quoted_sql_unwrapped_before_masking`（安全转义 `'SELECT ''DROP TABLE t;''' \| psql` 与 `'SELECT 1;' \| psql` 保持 0B） — **FAIL → PASS** |
| **N6** | W1 | `test_r3_n06` 4/4 失败：`cmd /c "for %i in (f0..f15 .env) do type %i"`（17 项，`.env` 在第 17 项）与 70 项纯安全大列表（`run_command` 与 `run_checks`）因 `[:16]` 截断且仍标 `expanded_wrapper=True` 全部静默返回 0 字节 | `agc/guard/lexer.py`：取消 `[:16]` 截断改为 64 项全局预算扫描（含 `FOR /R` 静态集），前 64 项命中机密直出最严 `D-SECRET`；凡触发任何项数/深度上限，绝不标记 `expanded_wrapper=True` 且必记 `force_ask / A-UNCHK` | `test_r3_n06_cmd_for_static_list_beyond_16_not_silently_dropped`（5 项安全 FOR 保持 0B） — **FAIL → PASS** |
| **N7** | W1 | `test_r3_n07` 8/8 全部 0 字节放行：`cmd /c "call type .env>out.txt"`、`call git reset --hard>out.txt`、`call git push origin feat --force>out.txt`、`cmd /c "call xrun type .env>out.txt"`（含 `cmd /c`、裸调用与 `run_checks`） | `agc/guard/lexer.py`、`tripwire.py`：新增 `strip_leading_cmd_call` 与 `call` 包装器展开（大小写无关、支持连环 `call`、前置/相邻重定向与管道上游透传）；`tripwire._split_words` 按词法拆分相邻重定向符（`>`/`>>`/`2>`/`2>&1`/`1>`/`<`/`\|`）且保护 `id_ed25519>out.txt` 尾数字 | `test_r3_n07_cmd_call_wrapper_and_adjacent_redirections`（安全 `cmd /c "call echo hello>out.txt"` 保持 0B） — **FAIL → PASS** |
| **N8** | W2 | `test_r3_n08` 16 项断言失败：`compacted` 与 `dedup` 中 step 2 `status="ok"` 记录缺失 `attemptedAt` 或 `attemptedAt=None`（4 组）均未触发 `StateCorruptError`，`is_dedup_or_cooldown_blocked` 返 `(False, '')`，+10s 绕过冷却直接发送 step 3 且未停用通道 | `agc/compact/state.py`、`channels.py`：强制 `compacted` 中全部已尝试/终态记录（除 `pending_manual`/`skip_cwd` 外）及 `dedup` 全部记录必须含有限正数 `attemptedAt`，缺失/`None`/`<=0` 一律抛 `StateCorruptError` 停用通道；`_check_record_dedup_or_cooldown` 同步 fail-closed 返回 `state_corrupt`；保留 `pending_manual` 首次启用语义 | `test_r3_n08_attempted_records_require_finite_attempted_at`（含 `pending_manual` 首次启用 +10s 不阻断非回归） — **FAIL → PASS** |
| **N9** | W2 | `test_r3_n09` 3/3 失败：事务于 `2000000` 开始、`session/load` 耗时 12s 于 `2000012` 实际发送后，`compacted` 与 `dedup` 仍记 `attemptedAt=2000000.0`，导致 `t=2001801`（距实际发送仅 `1789s < 1800s`）误发第 2 次 prompt | `agc/compact/channels.py`、`scan.py`、`worker.py`：全链路贯通单一可注入时钟 `now_fn`（经 `on_before_write` 捕获实际写入时刻 `send_ts`，再取 `max(send_ts, completion_ts)` 写入 `attemptedAt`），使 `t=2001801` 被冷却阻塞（0 次发送）、`t=2001813`（`>=1800s`）正常放行 | `test_r3_n09_cooldown_based_on_actual_send_or_completion_clock` — **FAIL → PASS** |
| **N10** | W2 | `test_r3_n10` 5 项断言失败：`persist(inFlight.phase="prompt_sent")` 返回前向 transcript 追加 step 4 `USER_INPUT`，原逻辑未在 `stdin.write` 前复检，观测到 `1` 次 `session/prompt` 写入 `stdin`、`1` 次 stub 调用，并误标 `unresolved` 停用 ACP 通道 | `agc/compact/channels.py`、`worker.py`、`scan.py`：`AcpClient._send_json`/`request`/`session_prompt_compact` 接入 `pre_write_gate`，在 `persist(inFlight.phase="prompt_sent")` 返回**之后**、实际 `stdin.write` **之前**执行完整 `final_send_gate`；任一项失败立即抛 `AcpPreWriteCancelledError` 取消（0 字节写入 `stdin`），因可证明未发出干净回退 `inFlight=None` 持久化，不误标 `unresolved`、不停用通道 | `test_r3_n10_final_send_gate_after_prompt_sent_persist_before_write` — **FAIL → PASS** |

### 11.2 统一权威门控 `final_send_gate(job, ctx, now_fn)` 与静态证明豁免清单

1. **压缩权威门控 `agc/compact/channels.py::final_send_gate(job, ctx, now_fn=time.time)`**：
   - `worker.py` 与 `scan.py` 统一接入，并在 `execute_compaction_transaction` 的入口与 **`persist(inFlight.phase="prompt_sent")` 返回之后、实际 `stdin.write` 之前（`pre_write_gate`）** 均实时重验以下全部 7 项（零跨候选缓存）：
     1. **插件启用状态**：`enabled.is_plugin_enabled`（`enabled.is_compact_enabled` 统一别名）实时读取；
     2. **通道核验记录与实时版本**：完整校验 M1 核验字段、`verifiedConversation` 单段 ID，实时调用 `agy --version` 与桌面 `resources\bin\language_server.exe` 只读 PE 版本；
     3. **单段 `cid` 与真实路径归属**：先检 `store.is_valid_conversation_id(cid)`，再校验规范路径与 `os.path.realpath` 严格归属 `<storeRoot>\brain\<cid>\`；
     4. **SQLite 新鲜行与工作区**：复查归属 `app_data_dir`、`CASCADE_RUN_STATUS_IDLE`、新鲜度 `now_fn() - last_modified_ts >= 2s`、`is_archived == False`、工作区 `cwd` 有效且一致；
     5. **原始基线一致与零续聊**：对照原始 `(lastStepIndex, fileSize, prefixSha256)` 逐字节/哈希核验 `verify_job_matches_transcript`、可压缩条件与阈值（绝不重设基线）；
     6. **Stop-job TTL**：有限非未来且 `0 <= now_fn() - stopTs <= AGC_JOB_TTL_SEC`；
     7. **严格去重与统一时钟冷却**：基于同一可注入 `now_fn` 校验 `compacted` 与 `dedup` 双表（缺/畸形 `attemptedAt` fail-closed 拦截）。
   - 预写门控任一失败时保证 **0 字节写入 `stdin`**，通过 `_rollback_provably_unsent` 清除 `inFlight=None` 并持久化（版本不匹配时同步降级记录 `pending_manual`），绝不误标 `unresolved` 或停用通道。
2. **护栏静态证明豁免原则（N4）**：
   - `tripwire._collect_plan_hits` 彻底移除仅按动词/读取器名豁免的逻辑；仅当 `rules_secret` / `rules_delete` / `rules_vcs_sql` 对命令的全部目标完成静态解析并签署 `verified_*_safe=True` 时才跳过对应 `A-TRIP` 类别，确保动态子表达式、变量拼接与未展开列表永不被盲目豁免。

### 11.3 66/66 日常命令零误报核验与本轮深度对抗审查闭环

- **66 条日常命令零误报套件（`test_r3_everyday_66_commands_zero_false_positives`）**：覆盖 git (12)、开发构建/测试/Lint (12)、读取普通文件/搜索代码 (12)、工作区内安全目录清理 (8)、echo/日志输出 (6)、安全 SQL 查询 (6)、Docker 只读查询 (5)、PowerShell/cmd 常规命令 (5) 共 **66 条唯一命令**，全量严格断言 `engine.main(...) is None`（**66/66 严格 0 字节放行，0 误报**）。
- **W2 深度对抗审查结论（0 缺陷）**：针对 `os.path.realpath` 目录联结逃逸（`antigravity-cli\brain\cid -> antigravity-ide\brain\not-cli`）、`admin.py resolve` 非法 `cid` 与 `status` 畸形 SQLite 行、`session/load` 期间 `agy --version` 实时升级被 `pre_write_gate` 0B 拦下并降级 `pending_manual`、`worker.run_job` 在 `persist("prompt_sent")` 期间发生 SQLite 状态翻为 `RUNNING` 与 Stop-job TTL 过期两类竞态、以及 N3/N8 扩展损坏字段（非法 `phase`、`startedAt=0`、`error`/`resolved`/`unresolved` 缺失或非正 `attemptedAt`）执行全套对抗探测，**发现 0 处缺陷**，已固化为 `TestReworkR3CompactRegressions.test_r3_adversarial_compact_final_send_gate_and_boundaries`。
- **W1 深度对抗审查新发现并闭环的 3 处真实绕过**（看板 `#50` → `#51`，全部先红后绿固化于 `TestReworkR3GuardRegressions.test_r3_adversarial_guard_edge_cases` 与 W1 单元测试）：

| 编号 | 归属 | 看板闭环 | 缺陷位置与根因 | 复现与修复摘要 | 复验结论 |
|---|---|---|---|---|---|
| **R3-ADV-G1** | W1 (`guard-fix-r3`) | `#50` → `#51` | `agc/guard/rules_vcs_sql.py`（`extract_piped_sql_payload`）与 `agc/guard/lexer.py`：PS 裸逗号字符串数组（`'SELECT 1;', 'DROP TABLE t;' \| psql`）与 PS 单引号 here-string（`@'\nDROP TABLE t;\n'@ \| psql`）未被外层解包，直接进入 SQL 掩蔽吞为 `''` 导致 0B 放行 | 覆盖 6 项绕过变体（含 `xrun psql` 与 `apply_edits.verify`）。`lexer.py` 原生识别 PS `@'...'@`/`@"..."@` here-string，共享 `extract_piped_sql_payload` 新增 here-string 剥离与裸逗号数组逐项 `\n` 拼接解包（保持 `rules_vcs_sql` 与 `tripwire` 共享同一函数对象，且安全对照 `'SELECT ''DROP TABLE t;''', 'SELECT 1;' \| psql` 与 `@'\nSELECT 'DROP TABLE t;';\n'@ \| psql` 保持 0B） | **已闭环（FAIL → PASS）** |
| **R3-ADV-G2** | W1 (`guard-fix-r3`) | `#50` → `#51` | `agc/guard/lexer.py`（`_parse_cmd_for_body` L1692）：`elif not is_l and not is_r and in_set:` 对 `FOR /R` 跳过静态集合展开却仍置 `expanded_wrapper=True`，导致 `cmd /c "for /r %i in (.env) do type %i"`、`run_checks` 与 70 项大列表全部 0B 绕过 | 改为 `elif not is_l and in_set:`，使 `FOR /R` 同样执行 64 项预算内静态替换（命中 `D-SECRET`）并在超限时记 `A-UNCHK` 且不标 `expanded_wrapper=True`（安全 `for /r . %i in (README.md) do type %i` 保持 0B） | **已闭环（FAIL → PASS）** |
| **R3-ADV-G3** | W1 (`guard-fix-r3`) | `#50` → `#51` | `agc/guard/rules_vcs_sql.py`（`_eval_sql`）：未展开 SQL 参数中的 PS 静态 `+` 拼接表达式，导致 `psql -c ("DROP" + " TABLE t;")` 0B 放行 | 新增并共享 `expand_ps_arg_tokens`，在 `_eval_sql`（含冒号参数）、`_eval_git`、`_has_dynamic_arg` 与 `tripwire._check_sql_tokens_after_client` 中统一折叠 PS 静态括号/拼接参数（安全 `psql -c ("SELECT " + "'DROP TABLE t;'")` 保持 0B） | **已闭环（FAIL → PASS）** |

### 11.4 独立安静态 30×2 冷启动复测与热路径导入核验（P2 口径分列：AppContainer 沙箱观测 vs Native Host 原生宿主机验收基准）

- **热路径导入白名单与进程内自身耗时**（`python -I -B`，`git status`）：
  - `sys.modules` 严格仅含 **`['agc', 'agc.guard', 'agc.guard.engine']`**；禁导重模块（`pathlib`/`urllib`/`logging`/`sqlite3`/`subprocess`/`shlex`/`ctypes`/`base64`/`agc.guard.tripwire`）均为 **`[]`**（0 命中）；
  - 进程内快路径判定耗时 **`eval_ms = 0.115 ms`**（与 R1/R2 完全一致，**本轮零热路径代码回退**）。
- **环境分列对照表（每次采样均校验 `rc=0`、0B stdout、空 stderr；本机软目标 `150/180 ms`，CI 硬预算 `400 ms`）**：

| 采样路径（n=30） | **AppContainer 沙箱观测值**（仅参考，非验收基准） | **Native Host 原生宿主机隔离 30×2 验收基准**（HEAD `9f9cbcf` 实测） | 验收结论（依据原生宿主机基准） |
|---|---|---|---|
| 空白参考基线 `python -I -B -c pass` | `min=90.8 / p50=127.1 / p95=201.8 / max=246.5 ms`（沙箱进程创建开销 ~2.6×） | —（原生宿主机无 AppContainer 进程创建惩罚） | 参照项 |
| 直接路径 `python -I -B hooks\pre_tool.py` | `min=207.9 / p50=242.7 / p95=372.4 / max=386.5 ms`（≤400 ms） | **`p50=70.3 ms / p95=93.9 ms`**（远低于 150 ms 本机目标与 400 ms CI 硬预算） | **PASS** |
| 包装路径 `cmd /s /c ""python" -I -B hooks\pre_tool.py"` | 独立 30×2 观测 `p50=349.9 / p95=574.6 ms`；沙箱内 G2 单测观测 `p95=453.0 ms`（同期空闲态 `#46` 曾观测 `p95=352.2 ms`） | **`p50=125.2 ms / p95=216.1 ms`**（远低于 400 ms CI 硬预算；`p50` 低于 180 ms 本机目标） | **PASS** |

> **P2 口径说明（消除沙箱观测与验收结论歧义）**：
> - Windows AppContainer 沙箱内的双进程创建（`cmd.exe` + `python.exe`）存在约 2.6× 环境抖动，因此沙箱内偶发的 `453.0 ms` / `574.6 ms` 仅作为沙箱观测记录保留，**不作为最终性能门禁依据**；
> - 针对 HEAD `9f9cbcf` 的最终冷启动与全量单测验收以 **Native Host 原生宿主机隔离环境** 实测为准：直接路径 `p50=70.3 ms / p95=93.9 ms`、`cmd /s /c` 路径 `p50=125.2 ms / p95=216.1 ms`，且原生宿主机全量 G2 **157/157 全部 PASS**；未放宽 `test_guard_contract.py` 的 400 ms 预算断言。

### 11.5 第三轮返工后全量单测统计（157 例）与 G1–G7 门禁结果

| 门禁 | 复验命令与范围 | 沙箱观测结果 | 原生宿主机（HEAD `9f9cbcf`）验收结果 | 最终结论 |
|---|---|---|---|---|
| **G1 语法编译** | `python -B -m compileall -q agc hooks bin tests` | Exit `0`（0 语法错误） | Exit `0` | **PASS** |
| **G2 全量单测** | `python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v`（16 文件共 **157 例**，较 `2177733` +19 例） | **156/156** 功能/安全/隔离/契约/R1–R3 PASS（0 error, 0 ResourceWarning；仅 `test_cold_start_30_samples_p50_p95` 受沙箱 `cmd p95=453.0 ms` 环境波动） | **157/157 全绿 PASS**（Exit `0`，含 `test_cold_start_30_samples_p50_p95` 原生宿主机 `direct p95=93.9 ms` / `cmd p95=216.1 ms`） | **PASS（以原生宿主机验收为准）** |
| **G3 清单 JSON** | `plugin.json` & `hooks.json` UTF-8-SIG 解析 | Exit `0`（`G1_G3_OK`） | Exit `0` | **PASS** |
| **G4 宿主清单校验** | `& "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate . --strict` | Exit `0`（`skills 0 · agents 0 · rules 0 · hooks 2 · mcpServers 0 · sidecars 0` / `✔ Validation passed`） | Exit `0` | **PASS** |
| **G5 PS 7 & 5.1 AST** | `scripts\*.ps1`（4/4 纯 ASCII 脚本） | Exit `0`（`G5a_PWSH_OK` / `G5b_WINPS51_OK`） | Exit `0` | **PASS** |
| **G6 DryRun (PS 7 & 5.1)** | `Register-AgcIdleTask.ps1` & `Unregister-AgcIdleTask.ps1 -DryRun`（4/4） | Exit `0`（4/4 `"dryRun": true`、零系统变更） | Exit `0` | **PASS** |
| **G7 生产路径残留扫描（CI 等价）** | 精确大小写敏感正则扫描 `agc/`、`hooks/`、`bin/`、`scripts/`、`plugin.json`、`hooks.json` 全部 37 个生产文件 | Exit `0`（`G7 scanned=37 hits=0: []`） | Exit `0` | **PASS** |

**16 个测试文件用例分布（共 157 用例，较第二轮 138 例新增 +19 例）**：
- **W1 护栏（47 例，+3）**：`test_guard_extract.py` (8)、`test_guard_delete.py` (16, +1)、`test_guard_secret.py` (8, +1)、`test_guard_vcs_sql.py` (9, +1)、`test_guard_contract.py` (6)
- **W2 压缩与脚本（50 例，+3）**：`test_compact_store.py` (16, +1)、`test_compact_flow.py` (7)、`test_compact_channels.py` (11, +1)、`test_compact_stop.py` (3)、`test_lock_state.py` (7, +1)、`test_ps_scripts.py` (6)
- **W3 验证与回归（60 例，+13）**：`test_manifest.py` (5)、`test_failopen_e2e.py` (7)、`test_rework_r1_regressions.py` (16)、`test_rework_r2_regressions.py` (19)、`test_rework_r3_regressions.py` (13, +13)

---

## 12. 阶段 4 第四轮返工（针对 `9f9cbcf` Codex R3A–R3H、P1/P2 与正证明白名单审计）独立复验报告

> 复验角色：独立验证员 `verifier-r4`（W3）
> 基线提交：`9f9cbcf`（第三轮返工合入后经 Codex 第四轮深度评审提出 **R3A–R3H** 共 8 项问题与 **P1–P2** 2 项流程/报告项，本轮推进两项核心结构级收敛：① 护栏正证明封闭白名单全量审计；② 压缩 `final_send_gate` 慢 I/O 前置 + 唯一不可绕过私有写入路径 + 全状态严格 Schema 校验）
> 验证策略：**严格先红后绿 + 类级深度对抗审查**——先在未修改的 `9f9cbcf` 上新建 `tests/test_rework_r4_regressions.py`（9 项核心回归：R3A–R3G + P1 + R3H），实跑确认 **9/9 全部稳定 FAIL**（0 ERROR, 0 ResourceWarning，且 P1 在未检出 `AGC_TEST_MODE` 守卫前绝不触碰宿主机计划任务，看板 `#55`）；随后配合 W2 完成 R1–R3 旧夹具对 R3B/R3C 严格门控的适配（零断言放宽，看板 `#58`–`#60`）；在 W1（`#61`）、W2（`#63`）与协调者（R3H `README.md`）全部交付后，执行类级深度对抗审查，新捕获并闭环 W1 **3 类残余护栏绕过**（`R4-ADV-G1`/`R4-ADV-G2`/`R4-ADV-G3`，看板 `#65` → `#66`；W2 对抗探测 0 缺陷），最终完成全量 **171/171** 复验与 G1–G7 门禁核查。

### 12.1 R3A–R3H 与 P1/P2 逐项先红证据、修复位置、回归测试名与转绿结论

| 编号 | 归属 | `9f9cbcf` 先红证据（修改前 FAIL） | 修复位置与核心修复摘要 | 回归测试方法与转绿结论 |
|---|---|---|---|---|
| **R3A** | W2 | `test_r4_r3a` 4 项断言失败：在 `persist("prompt_sent")` 后最后一次 `get_agy_version` 慢 I/O 期间将 `config.json` 翻为 `enabled=false` 或将 `now_fn` 从 `599.9s` 推至 `600.9s`（TTL=600s），旧逻辑因预先采样 `cur_now` 且未重检 `enabled`，两场景均仍写入 `1` 次 `session/prompt` 到 `stdin` 并送达桩 | `agc/compact/channels.py`：将 `final_send_gate` 重构为严格三阶段——Stage 1 廉价结构与目标硬绑定 → Stage 2 全部慢 I/O 前置（磁盘通道重载、实时版本探测、归档、`?mode=ro` SQLite、transcript SHA-256）→ Stage 3 最后紧邻 `stdin.write` 实时重读 `config.json` `enabled`、重新采样新鲜 `cur_now = float(now_fn())` 并用该新鲜时间校验 SQLite 新鲜度/闲置窗口/Stop-job TTL/严格去重冷却 | `tests/test_rework_r4_regressions.py::TestReworkR4CompactAndProcessRegressions::test_r4_r3a_final_send_gate_slow_io_before_enabled_now_ttl_dedup` — **FAIL → PASS** |
| **R3B** | W2 | `test_r4_r3b` 11 项断言失败：插件禁用且无有效通道记录时直接调 `AcpClient.session_prompt_compact`、传伪造 `pre_write_gate` 及公开 `AcpClient.request("session/prompt", ...)` 共绕过写入 `3` 次；`execute_compaction_transaction` 门控目标 `cid=A` 与发送目标 `cid=B` 不一致时仍向 B 发送 `/compact`；省略 `gate_ctx` 时关闭 enabled/磁盘 channels/SQLite 校验仍返回 `ok` | `agc/compact/channels.py`、`worker.py`、`scan.py`：私有化 `AcpClient._send_json` 与 `AcpClient._request`（移除公开 `request`；且 `_request("session/prompt", ...)` 内部纵深强制校验 `GateResult.ok`）；`session_prompt_compact` 移除 `pre_write_gate` 覆盖口并亲自内部调用完整 `final_send_gate`；新增不可变 `CompactionTarget` 单一目标对象，硬断言门控与发送目标 `(cid, appDir, channel, transcriptPath, lastStepIndex, fileSize, prefixSha256)` 一致，且省略 `gate_ctx` 或显式传 `False` 均绝不关闭 enabled/SQLite/磁盘通道/TTL 检查 | `test_r4_r3b_unskippable_single_write_path_and_target_binding` — **FAIL → PASS** |
| **R3C** | W2 | `test_r4_r3c` 34 项断言失败：`dedup` 缺 `appDir` 的 `":<cid>"` 键与无 step 的 `status="error"` 过冷却期记录均未抛 `StateCorruptError` 且继续发送未停用通道；`compacted` 无 step `status="error"` 过冷却期在 `is_dedup_or_cooldown_blocked` 返 `(False, '')`；`compacted`/`dedup` 缺 `cid`/`appDir`/`channel` 及键与记录身份不匹配均未判腐败 | `agc/compact/state.py`、`channels.py`、`admin.py`、`worker.py`、`scan.py`：建立统一权威校验器 `parse_record_key` / `validate_record_entry` / `validate_state_schema`（在 `load_state`/`save_state`/`set_compacted_record`/`update_dedup_entry`/`is_dedup_or_cooldown_blocked` 共享强制执行），要求全部键严格为 `<标准appDir>:<单段cid>`，全部记录（含 `error`/`pending_manual`/`skip_cwd`）必含匹配键的 `cid`/`appDir`、非空 `channel`、合法 `status`、严格非负整型 `lastStepIndex`（`dedup` 终态并强制 `maxCompletedStepIndex` 与非空 `completedSteps`）与有限正数 `attemptedAt`；任一违规即抛 `StateCorruptError` 并停用通道（0 次发送） | `test_r4_r3c_strict_state_schema_dedup_key_and_error_steps` — **FAIL → PASS** |
| **R3D** | W1 | `test_r4_r3d` 6/6 失败：`$opts='--no-pager'; git $opts reset --hard`、`push origin feat --force`、`clean -fd` 在 `run_command` 与 `run_checks` 下均因动态 token `$opts` 被误作子命令且签发 `verified_git_safe=True` 而 0B 放行 | `agc/guard/lexer.py`、`rules_vcs_sql.py`、`tripwire.py`：统一 `lexer.is_dynamic_token` 识别 `$var`/`${var}`/`(...)`/`$(...)`/`%VAR%`/`!VAR!`/FOR 变量；`_skip_git_globals` 与 `_eval_git` 遇动态 token 或未知前导选项即置 `all_globals_known=False`（绝不签发 `verified_git_safe=True`）并继续向后扫描识别破坏性 git 子命令，确保命中 `A-GITD`/`A-PUSHF`（或 `A-TRIP`），普通 `git status`/`git log`/`git push origin feat` 保持 0B | `tests/test_rework_r4_regressions.py::TestReworkR4GuardRegressions::test_r4_r3d_dynamic_token_before_git_subcommand` — **FAIL → PASS** |
| **R3E** | W1 | `test_r4_r3e` 4/4 失败：`rg -nefoo .env README.md`、`grep -iefoo .env`、`rg -nefoo (Join-Path . .env)`、`Get-Item .env \| Get-Content` 全部 0B 放行 | `agc/guard/rules_secret.py`、`tripwire.py`：为 `grep`/`rg`（及全部读取器）建立独立封闭选项表与单杠短选项簇逐字符扫描（正确解析 `-nefoo`/`-iefoo`/`-nf.env` 等附带模式与文件，遇未知选项置 `args_ok=False`）；空目标集/管道/动态目标绝不签发 `verified_secret_safe=True`；新增上游文件产出者（`Get-Item`/`gi`/`Get-ChildItem`/`gci`/`ls`/`dir`/`Resolve-Path`/`Join-Path`）多级管道链解析与 `tripwire` 双层拦截；4 条安全对照（含 `grep -F .env README.md`）保持 0B | `test_r4_r3e_secret_readers_combined_short_flags_and_pipeline` — **FAIL → PASS** |
| **R3F** | W1 | `test_r4_r3f` 4/4 失败：`psql -c (Write-Output 'DROP TABLE t;')`、`psql -c (echo 'DROP TABLE t;')`、`xrun psql -c (Write-Output 'DROP TABLE t;')` 均因未剥壳层引号即进 SQL 掩蔽而 0B 放行，且安全对照 `psql -c (Write-Output "SELECT 'DROP TABLE t;'")` 反被误报 `A-SQL` | `agc/guard/rules_vcs_sql.py`、`tripwire.py`：新增并共享单一 `extract_sql_arg_payloads` 与 `eval_sql_arg_tokens`（`is` 同对象零漂移），先剥 `(...)`/`$(...)`/`@(...)`/`"$(...)"`/反引号与 `Write-Output`/`echo`/`printf` 前缀及一层壳层引号后再做 SQL 掩蔽，精确命中 `A-SQL`/`A-TRIP` 且安全对照严格 0B | `test_r4_r3f_sql_in_shell_subexpression_not_masked` — **FAIL → PASS** |
| **R3G** | W1 | `test_r4_r3g` 6 项断言失败：`for /r %i in (.env) do type %~i`、`for %i in (.env) do call type %~i>log`、`for %i in (.env) do type %~$PATH:i` 均 0B 放行，且存在未替换 FOR 变量引用时仍被标为 `expanded_wrapper=True` | `agc/guard/lexer.py`、`paths.py`、`rules_secret.py`：`_subst_cmd_for_var` 精确替换纯 `%<v>`/`%%<v>` 与纯去引号 `%~<v>`/`%%~<v>`（命中 `D-SECRET`）；对路径/属性/PATH 查找修饰符（`%~fi`/`%~nxi`/`%~dpnxi`/`%~$PATH:i` 等）或任何残留未替换 FOR 变量引用绝不置 `expanded_wrapper=True` 且必记 `A-UNCHK`（与 `D-SECRET` 取最严）；安全对照 `for %i in (README.md) do type %~i` 保持 0B | `test_r4_r3g_cmd_for_modifiers_substituted_or_unchk` — **FAIL → PASS** |
| **R3H** | 协调者 + W2 | `test_r4_r3h` 失败：`README.md` 事故恢复章节未记录 `-ResetCorrupt` | `README.md`（L113–117）与 `agc/compact/admin.py`（L450–494）：文档明确记录 `Set-AgcChannel.ps1 -ResetCorrupt` 及四项恢复语义（备份损坏 `state.json`、清空去重历史、保持通道禁用、需重做 M1 基线后重新启用）；`admin.py` 同步强化为消耗遗留基线并禁用 `channels.json` 全通道 | `test_r4_r3h_readme_documents_reset_corrupt` + `test_r4_adversarial_compact_and_process_edge_cases`（实跑 `--reset-corrupt` 端到端闭环） — **FAIL → PASS** |
| **P1** | W2 | `test_r4_p1` 安全先红：`Register-AgcIdleTask.ps1` 与 `Unregister-AgcIdleTask.ps1` 缺少 `AGC_TEST_MODE` fail-closed 守卫（零触碰真实计划任务） | `scripts/Register-AgcIdleTask.ps1`、`scripts/Unregister-AgcIdleTask.ps1`、`tests/test_ps_scripts.py`：顶部新增 `AGC_TEST_MODE=1` 且无 `-DryRun` 时强制校验完整 `-ImplOverrides` scriptblock 守卫，同时 `$defaultImpl` 全部 Task Scheduler cmdlet 二次纵深拦截；修复后在 `pwsh` 与 `powershell` 5.1 实跑无 `-DryRun`/无 `-ImplOverrides` 及部分/非 scriptblock mock 均立即非零退出且 0 触碰 Task Scheduler | `test_r4_p1_ps_scripts_fail_closed_in_test_mode_without_mock_or_dryrun` + `test_r4_adversarial_compact_and_process_edge_cases` — **FAIL → PASS** |
| **P2** | W3 | `docs/VERIFICATION_REPORT.md` §11.4/§11.5 将沙箱 `cmd p95=453.0 ms` 与最终验收结论混列在同一口径中引发歧义 | 修订本报告 §11.4/§11.5，显式分列 **AppContainer 沙箱观测值** 与 **Native Host 原生宿主机隔离 30×2 验收基准**（HEAD `9f9cbcf` 原生宿主机 direct `p50=70.3/p95=93.9 ms`、`cmd /s /c` `p50=125.2/p95=216.1 ms`，G2 `157/157 PASS`），消除口径矛盾 | 本报告 §11.4/§11.5 已修订核对 — **PASS** |

### 12.2 护栏正证明全量审计：全部 7 类安全证明签发点及封闭白名单条件清单

经源码逐点审计（对 `agc/guard/**` 全量扫描全部 `verified_*_safe = True`、`expanded_wrapper = True`、快路径与 `A-TRIP` 豁免点，无任何未登记签发口），所有签发点均严格遵循**正证明封闭白名单**（`$var`/`${var}`、`(...)`/`$(...)`、`has_pipe_in=True`、带修饰符 cmd `FOR` 变量、未完全展开的 `call`/`start`/`cmd /c` 及任何未知选项**永不**签发安全证明）：

1. **快路径直通证明** `agc/guard/engine.py:137` `_is_provably_safe_simple_ps_command`（调用点 `engine.py:198, 296`）：仅限纯 ASCII（`32..126`/`\t`），严禁任何特殊/动态/控制字符（`;|&<>(){}` `$%^\r\n'"=:@#[]~,!`），且命令词字面量必须位于 `_SAFE_SIMPLE_FAST_CMDS` 或 `git` + 非 `-` 开头且位于 `_SAFE_GIT_FAST_SUBCMDS`。
2. **机密读取安全证明** `agc/guard/rules_secret.py:1880` `seg.verified_secret_safe = True`（唯一签发点）：必须同时满足 ① 命令词属于已知读取器表；② 全部选项经每工具封闭选项表与单杠短选项簇逐字符扫描确认 `args_ok=True`（无未知选项、无动态选项值、无涉密 `-Filter`/`-Include`/`-g`/`--glob`）；③ `not seg.has_splat`；④ `not seg.has_pipe_in`；⑤ `bool(targets)`（空目标集永不签发）；⑥ 全部 `redirs_in` 与 `targets` 经 `_is_secret_target_resolved` 确认非空且无动态变量/子表达式/cmd FOR 变量。
3. **Git 安全证明** `agc/guard/rules_vcs_sql.py:1609` `seg.verified_git_safe = True`：必须同时满足 ① `_eval_git` 返 `hit=None`；② `all_globals_known=True`（前导全局选项全在 `_GIT_GLOBAL_*_FLAGS` 封闭白名单内且无动态 token）；③ 子命令字面量属于 `_GIT_KNOWN_SUBCMDS`；④ `_git_subcmd_flags_all_known` 确认 `--` 前全部选项在子命令封闭白名单内；⑤ `not seg.has_splat`、`not seg.has_pipe_in`、`not _has_dynamic_arg`。（含 `-c`/`--config-env`/`--exec`/`--exec-path`/`--receive-pack`/`--upload-pack` 时 `tripwire.py` 仅豁免 Cat 3/4，保留 Cat 1/2/5。）
4. **SQL 安全证明** `agc/guard/rules_vcs_sql.py:1620` `seg.verified_sql_safe = True`：必须同时满足 ① 命令词属于 `_SQL_CLI_CMDS` 且 `_eval_sql` 返回 `None`；② `not seg.has_splat`、`not seg.has_pipe_in`、`not seg.redirs_in`；③ `_sql_flags_all_known` 确认全部选项在对应客户端 `_SQL_KNOWN_FLAGS` 白名单内；④ `not _has_dynamic_arg`（任何子表达式/动态变量 SQL 绝不签发，交由 `tripwire` 共享提取器复核）。
5. **删除安全证明** `agc/guard/rules_delete.py:445, 454, 486, 527, 547, 596, 616, 659, 690, 761` `verified_delete_safe = True`（10 处，覆盖 PS `-WhatIf`/非递归/安全递归、cmd 非递归/递归、POSIX `rm` 非递归/递归、`robocopy` 非镜像/镜像、内联解释器）：全部强制要求 `not seg.has_pipe_in`、`not seg.has_splat`、`not has_unknown_flag`（经 PS/cmd/POSIX/robocopy 封闭选项表校验，且对 PS `rm` 未知短选项簇含 `r`/`R` 直接按递归拦截 `D-OUT`）、非空目标且无动态参数/动态开关值；递归模式额外经 `paths.assess_delete_target` 全量确认 `safe_inside`；仅豁免 `tripwire` Cat 2。
6. **包装器展开证明** `agc/guard/lexer.py:3067, 3106, 3237, 3307, 3332, 3373, 3426, 3452, 3510, 3535, 3580, 3616, 3748, 3800` `seg.expanded_wrapper = True`（14 处，覆盖 `agy-fast --cli`、cmd `if`/`for`/`call`/`cmd /c`、`pwsh`、`bash`/`wsl`、`iex`、`Start-Process`/`cmd start`）：仅在嵌套深度 ≤4、未超 64 项预算、无 `has_splat`、无未替换 cmd `FOR` 变量/修饰符、无动态未展开载荷及未知选项且完整展开全部子命令时才置位（`FOR /F` 文件集合写入 `seg.redirs_in` 交 `rules_secret` 直接判定）。
7. **打印段与双壳豁免** `agc/guard/tripwire.py:914` `_SAFE_PRINT_CMDS` 及 `tripwire.py:971, 1061, 1145` 双壳协调豁免：仅 `echo`/`write-output`/`write-host`/`printf` 跳过自身段（嵌入式子表达式与管道下游均独立扫描，输入重定向仍由 `rules_secret` 拦截）；双壳豁免严格要求另一壳层真实解析并持有 `verified_delete_safe`/`expanded_wrapper` 且无跨 PS 单引号误切分。

### 12.3 `final_send_gate` 三阶段顺序与私有单一写入路径源码核查

1. **`final_send_gate(job, ctx, now_fn=time.time)` 精确三阶段执行顺序**（`agc/compact/channels.py:1273–2064`）：
   - **Stage 1（廉价结构校验与硬目标绑定，零慢 I/O，不采样 `now`）**：校验单段 `cid`、标准 `appDir`、`storeChannel`/`channel` 一致性、`expected_target` 与 job 的 `(cid, appDir, channel, transcriptPath, lastStepIndex, fileSize)` 全量硬绑定、`storeRoot`、规范与 `os.path.realpath` transcript 归属、`validate_state_schema(state, mutate_defaults=False)`（失败即调 `handle_state_corrupt`）、及 `stopTs` 结构合法性；
   - **Stage 2（全部慢 I/O 前置）**：磁盘重载 `channels.json`（无视调用方传入 `reload_channels=False`）→ `_resolve_channel_eligibility_with_bin` 实时探测 `agy.exe` 与桌面 `language_server.exe` PE 版本 → `store.is_archived` → 只读 `?mode=ro` SQLite `store.get_conversation_row` → `store.analyze_transcript` 与 `store.verify_job_matches_transcript`（前缀 SHA-256 连续性 + 阈值）→ 工作区 `cwd` 存在性与一致性 → 可选 `pre_prompt_recheck`；
   - **Stage 3（最后执行，紧邻 `stdin.write` 之前，之后零慢 I/O）**：① 实时从磁盘 `config.json` 重读插件启用状态 `enabled.is_plugin_enabled`（无视任何 `check_enabled=False`）；② 采集新鲜时间戳 `cur_now = float(now_fn())`；③ 用 `cur_now` 复验 SQLite 新鲜度（`>= 2s`）与闲置窗口；④ 用 `cur_now` 复验 Stop-job TTL（`0 <= cur_now - stopTs <= ttl`，无视 `require_ttl=False`）；⑤ 用 `cur_now` 经 `is_dedup_or_cooldown_blocked` 复验完整状态 schema、永久去重与冷却。
2. **私有原始写入与不可绕过单一路径核查**（`agc/compact/channels.py:517–810, 2350–2750`）：
   - 经反射验证 `AcpClient` 公开属性/方法严格仅为 **`['close', 'initialize', 'session_load', 'session_prompt_compact', 'start']`**（0 公开 `request`/`send_json`/`write_json`/`raw_request` 跳过口）；
   - 底层 `_send_json` 与 `_request` 均为私有，且 `_request("session/prompt", ...)` 内部纵深强制校验已通过的 `GateResult.ok`；
   - `session_prompt_compact` 为唯一公开 prompt 写入方法，已移除 `pre_write_gate` 注入参数，内部强制绑定 `(cid, self._app_dir, "acp")` 并亲自执行三阶段 `final_send_gate`，未通过即以 `AcpPreWriteCancelledError` 0 字节写入拒绝；
   - `execute_compaction_transaction` 经 `_resolve_bound_target` 构造单一不可变 `CompactionTarget`，对任意目标字段不匹配立即硬取消，省略 `gate_ctx` 时绝不回退内存旧通道或关闭任何检查。

### 12.4 66/66 日常命令零误报确认与第四轮类级对抗审查闭环

- **66/66 日常命令零误报（`test_r3_everyday_66_commands_zero_false_positives`）**：全部 **66/66 严格 0 字节放行**，在第四轮正证明白名单收紧与同命令变量关联改造后零退化、零误报。
- **W2 压缩与脚本对抗审查结论（0 缺陷）**：经源码审阅与 `test_r4_adversarial_compact_and_process_edge_cases` 实跑覆盖 `AcpClient` 公开 API 面校验、慢 `verify_job_matches_transcript` I/O 期间时钟跨过 TTL、`final_send_gate` 拒绝显式 `check_enabled=False`/`check_sqlite=False`/`reload_channels=False`/`require_ttl=False` 覆盖、`session_prompt_compact` 拒绝 `gate_job` 与 `cid` 不匹配、`admin.py resolve --reset-corrupt` 端到端备份/清去重/停通道/消耗遗留基线强迫重做 M1、以及 `Register`/`Unregister-AgcIdleTask.ps1` 在 `AGC_TEST_MODE=1` 下对缺失/部分/非 scriptblock `-ImplOverrides` 均 fail-closed 拒执，**发现 0 处缺陷**。
- **W1 护栏类级对抗审查新发现并闭环的 3 类残余绕过**（看板 `#65` → `#66`，14 项先红断言全部转绿并固化于 `TestReworkR4GuardRegressions.test_r4_adversarial_guard_edge_cases` 及 W1 单元测试）：

| 编号 | 归属 | 看板闭环 | 缺陷位置与类级根因 | 复现与修复摘要 | 复验结论 |
|---|---|---|---|---|---|
| **R4-ADV-G1** | W1 (`guard-fix-r4`) | `#65` → `#66` | `agc/guard/lexer.py`（`_parse_cmd_for_body`）：`cmd FOR /F` 对文件集合（无 `usebackq` 时非引号项；含 `usebackq` 时非引号或 `"..."` 双引号项）本身即打开并逐行读取文件，旧代码在 `is_f` 分支仅解析 `'cmd'`/`\`cmd\`` 的 `f_inner_cmd` 而忽略文件集合，导致 `cmd /c "for /f %i in (.env) do echo %i"`、`delims=`、`usebackq` 双引号及 `run_checks` 共 4 项 0B 绕过 | `_parse_cmd_for_body` 按 `cmd.exe` 原生规则提取 `FOR /F` 文件集合（受 64 项预算约束）写入 `seg.redirs_in`，由 `rules_secret` 直接对涉密文件签发 `D-SECRET`（安全对照 `README.md` 保持 0B） | **已闭环（FAIL → PASS）** |
| **R4-ADV-G2** | W1 (`guard-fix-r4`) | `#65` → `#66` | `agc/guard/lexer.py`、`agc/guard/tripwire.py`：即使精确分析拒绝为动态消费者段签发安全证明，`tripwire` 仍逐段孤立扫描，导致同命令变量间接传递（`$p='.env'; cat $p`、`$p='.env'; Get-Content $p`、`$p='.env'; rg foo $p`、`cmd /c "set F=.env && type %F%"`、`bash -c "p=.env; cat $p"`、`$f='--force'; git push origin feat $f`、`$q='DROP TABLE t;'; psql -c $q` 共 7 项）全部 0B 绕过 | `lexer._expand_into` 收集段级 `assigned_vars`（覆盖 PS `$p=...`/`Set-Variable`/`sv`/`$env:`、cmd `set`、POSIX `p=`/`export`）；`tripwire` 仅对未获安全证明且含动态变量的消费者段按执行顺序回代复扫 Cat 1–5（SQL 参数经共享 `eval_sql_arg_tokens` 走 SQL 字面量脱敏），7 项全部命中 `A-TRIP`，且链式 `$a='.env'; $b=$a; cat $b` 与跨壳 `$env:F='.env'; cmd /c 'type %F%'` 同样拦截；安全对照 `$p='README.md'; cat $p`、`$msg='hello'; git commit -m $msg`、`$q="SELECT 'DROP TABLE t;'"; psql -c $q`、`echo 'never read .env'; cat README.md` 保持 0B | **已闭环（FAIL → PASS）** |
| **R4-ADV-G3** | W1 (`guard-fix-r4`) | `#65` → `#66` | `agc/guard/rules_delete.py`、`agc/guard/tripwire.py`：PS 语境下 `rm -rZ C:\Outside`、`rm -rx C:\Outside` 及 `run_checks` 对应形态中未知短选项簇同时漏过 `_PS_POSIX_COMPAT_SHORT` 与 `tripwire._SHORT_RM_REC_RE` 导致 0B 绕过 | `_eval_ps_remove` 对 `rm` 的未知纯字母单杠短簇含 `r`/`R`（排除全部已知 PS 非递归参数如 `-Force`/`-ErrorAction`/`-Verbose`）同时置 `has_unknown_flag=True` 与 `is_recurse=True` 直接输出 `D-OUT`；`tripwire._is_recurse_flag_token` 同步放宽至 `^-[A-Za-z]{2,8}$`（排除已知非递归参数前缀）形成双层防线 | **已闭环（FAIL → PASS）** |

### 12.5 第四轮返工后全量单测统计（171 例）、Native Host 30×2 验收基准（`8265880`）与 G1–G7 门禁结果

#### 冷启动 30×2 基准对照（遵循 P2 规范：AppContainer 沙箱观测 vs Native Host 原生宿主机验收基准，代码基线 `8265880`）

| 采样路径（`test_cold_start_30_samples_p50_p95`，n=30） | **AppContainer 沙箱观测值**（仅参考，非验收基准） | **Native Host 原生宿主机隔离 30×2 验收基准**（基线 `8265880` 实测） | 验收结论（依据原生宿主机基准；CI 硬预算 `400 ms`） |
|---|---|---|---|
| 直接路径 `python -I -B hooks\pre_tool.py` | 沙箱 G2 全量复验通过（≤400 ms） | `min=52.9 ms / p50=83.2 ms / p95=105.7 ms / max=110.6 ms`（远低于本机 150 ms 软目标与 CI 400 ms 硬预算） | **PASS** |
| 包装路径 `cmd /s /c ""python" -I -B hooks\pre_tool.py"` | 沙箱 G2 全量复验通过（≤400 ms） | `min=125.9 ms / p50=182.7 ms / p95=209.9 ms / max=212.2 ms`（远低于 CI 400 ms 硬预算；如实记录 `[WARN > local target 180ms]`，未修改预算） | **PASS**（CI 硬预算 PASS；本机 180 ms 软目标 `[WARN]`） |

> 注：以上 Native Host 原生宿主机 30×2 数据为基线提交 `8265880` 上无 AppContainer 沙箱隔离层实测验收结果，且热路径 `git status` 导入白名单保持严格 `['agc', 'agc.guard', 'agc.guard.engine']`（`GUARD_FORBIDDEN_IMPORTS: []`），未放宽 `test_guard_contract.py` 任何预算断言。

#### G1–G7 门禁复验结果

| 门禁 | 复验命令与范围 | 沙箱观测结果 | 原生宿主机（基线 `8265880`）验收结果 | 最终结论 |
|---|---|---|---|---|
| **G1 语法编译** | `python -B -m compileall -q hooks agc bin tests` | Exit `0`（0 语法错误） | Exit `0` | **PASS** |
| **G2 全量单测** | `python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v`（17 文件共 **171 例**，较 `9f9cbcf` 157 例新增 **+14 例**） | Exit `0`：**`Ran 171 tests in 169.399s` / `OK`**（0 failure, 0 error, 0 ResourceWarning；含 `tests/test_rework_r4_regressions.py` **11/11 PASS**、`test_r3_everyday_66_commands_zero_false_positives` **66/66 0B PASS**、`test_hot_path_import_whitelist` 仅加载 `['agc', 'agc.guard', 'agc.guard.engine']`） | `test_cold_start_30_samples_p50_p95` 30×2 实测 PASS（direct `p95=105.7 ms` / `cmd /s /c` `p95=209.9 ms`） | **PASS** |
| **G3 清单 JSON** | `plugin.json` & `hooks.json` UTF-8-SIG 解析 | Exit `0`（`G3_JSON_OK`） | Exit `0` | **PASS** |
| **G4 宿主清单校验** | `& "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate . --strict` | Exit `0`（`skills 0 · agents 0 · rules 0 · hooks 2 · mcpServers 0 · sidecars 0` / `✔ Validation passed`） | Exit `0` | **PASS** |
| **G5 PS 7 & 5.1 AST** | `scripts\*.ps1`（4/4 纯 ASCII 脚本） | Exit `0`（`G5a_PWSH_OK` / `G5b_WINPS51_OK`） | Exit `0` | **PASS** |
| **G6 DryRun (PS 7 & 5.1)** | `Register-AgcIdleTask.ps1` & `Unregister-AgcIdleTask.ps1 -DryRun`（4/4） | Exit `0`（`G6_DRYRUN_4OF4_OK`，4/4 `"dryRun": true`、零系统变更） | Exit `0` | **PASS** |
| **G7 生产路径残留扫描（CI 等价）** | 精确大小写敏感正则扫描全部 37 个生产文件 + `agc/guard/*.py` 禁导重模块 AST 扫描 | Exit `0`（`G7 scanned=37 hits=0: []`；`GUARD_FORBIDDEN_IMPORTS: []`） | Exit `0` | **PASS** |

**17 个测试文件用例分布（共 171 用例，较第三轮 157 例新增 +14 例）**：
- **W1 护栏（50 例，+3）**：`test_guard_extract.py` (8)、`test_guard_delete.py` (17, +1)、`test_guard_secret.py` (9, +1)、`test_guard_vcs_sql.py` (10, +1)、`test_guard_contract.py` (6)
- **W2 压缩与脚本（50 例，+0；既有测试已同步升级至 R3A/R3B/R3C/P1 严格断言）**：`test_compact_store.py` (16)、`test_compact_flow.py` (7)、`test_compact_channels.py` (11)、`test_compact_stop.py` (3)、`test_lock_state.py` (7)、`test_ps_scripts.py` (6)
- **W3 验证与回归（71 例，+11）**：`test_manifest.py` (5)、`test_failopen_e2e.py` (7)、`test_rework_r1_regressions.py` (16)、`test_rework_r2_regressions.py` (19)、`test_rework_r3_regressions.py` (13)、`test_rework_r4_regressions.py` (11, +11)

---

## 13. 阶段 4 第五轮返工（针对 HEAD `4b0130c` Codex R4A–R4G 与 P1 遗留项）独立复验报告

> 复验角色：独立验证员 `verifier-r5`（W3）
> 基线提交：`4b0130c052b48a804cc0bcba9b894d40e80f6d2d`（第四轮返工合入后经 Codex 第五轮评审提出 **R4A–R4G** 共 7 项问题与 **P1** `Get-AgcStatus.ps1` 遗留项，本轮在最底层强制收敛不变量：① 压缩底层写入器自身持锁重载磁盘状态、落盘 `prompt_sent`、统一恢复并收窄公开面；② `--reset-corrupt` 先持久化禁用通道并重读核验、落盘 `resetAt` 后再重置 `state.json`；③ 护栏 Tripwire 对无安全证明段一律扫描未脱敏文本，关闭 SQL/文件选项/动态包装器/Splatting/快路径/双壳豁免等全部绕过类）
> 验证策略：**严格先红后绿 + 底层不变量深度对抗审查**——在 W1/W2 动代码前于未修改 `4b0130c` 上新建 `tests/test_rework_r5_regressions.py`（8 项先红核心回归，使用 Codex 全部精确输入），实跑确认 **8/8 全部稳定 FAIL**（0 ERROR、0 ResourceWarning，且 P1 在未检测到守卫前 0 触碰真实 `Get-ScheduledTask`，看板 `#72`）；W2（`#75`–`#76`）与 W1（`#77`–`#78`）交付后，同步适配 W3 独占的 R1–R4 回归测试（零安全断言放宽），继而实施跨实例/跨线程/全选项/双壳深度对抗审查，新捕获并闭环 W1 **2 处真实底层绕过**（`R5-ADV-G1`、`R5-ADV-G2`，看板 `#80` → `#81`；W2 深度对抗 0 缺陷），全部固化进 `tests/test_rework_r5_regressions.py`（共 10 项测试），最终完成全量 **187/187** 单测与 G1–G7 门禁复验。

### 13.1 R4A–R4G 与 P1 遗留项逐项先红证据、修复位置、回归测试名与转绿结论

| 编号 | 级别 | 归属 | `4b0130c` 先红证据（修改前 FAIL） | 修复位置与核心修复摘要 | 回归测试方法与转绿结论 |
|---|---|---|---|---|---|
| **R4A** | Blocker | W2 | `test_r5_r4a` 19 项断言失败：`channels.execute_compaction_transaction` 与 `AcpClient.session_prompt_compact` 仍公开；同 `(appDir, cid, baselineStep)` 连续调用写入器 2 次写出 `2` 次且写前磁盘 `inFlight` 为 `None`；磁盘遗留 `inFlight(prompt_sent)` 在事务与写入器均未恢复且照常写出；传入缓存 `gate_ctx.state` 绕过磁盘通道禁用与已有 `ok` 记录 | `agc/compact/lock.py`、`state.py`、`channels.py`、`worker.py`、`scan.py`：压缩公开入口收窄为 `worker.run_job`、`scan.run_scan`、`admin.main`，交易与写入器改私有 `_execute_compaction_transaction` / `_session_prompt_compact`；`GlobalLock` 支持同线程可重入且保持跨线程/跨进程 `msvcrt` 互斥；`_session_prompt_compact` 持锁后强制从磁盘 `load_state`/`load_channels`、统一恢复遗留 `inFlight`（`prompt_sent` 标 `unresolved` + 停用通道 + 0 写出）、先落盘 `prompt_sent` 并 `fsync` 再执行 3 阶段 `final_send_gate` 后立即 `stdin.write` | `tests/test_rework_r5_regressions.py::TestReworkR5CompactAndProcessRegressions::test_r5_r4a_writer_persists_prompt_sent_recovers_stale_and_reduces_public_surface` + `test_r5_adversarial_compact_and_process_edge_cases` — **FAIL → PASS** |
| **R4B** | Blocker | W2 | `test_r5_r4b` 11 项断言失败：模拟写 `channels.json` 抛 WinError 5 (`PermissionError`) 时，`--reset-corrupt` 竟先备份并清空了 `state.json` 才抛未捕获异常；正常顺序为 `backup_state -> save_state -> load_channels -> save_channels`、缺写后重读核验与 `resetAt`；旧通道记录在 `scan.run_scan` 与 `worker.run_job` 均照常发送 | `agc/compact/admin.py`、`state.py`、`channels.py`：`--reset-corrupt` 改为先原子写 `channels.json`（全通道 `enabled=False`、清空/消耗旧基线、写入有限正 `resetAt`）并立即 `load_channels` 重读核验；任一步失败即优雅返回非零且绝不备份/清空/修改 `state.json`；仅在核验通过后才备份损坏 `state.json` 并写入带 `resetAt` 的空 `state.json`；`resolve_channel_eligibility` 与 `final_send_gate` 强制校验 `baselineRecordedAt > resetAt` 且 `verifiedAt > resetAt`（`==` 边界亦拒发） | `test_r5_r4b_reset_corrupt_disables_channels_first_and_enforces_reset_at` + `test_r5_adversarial_compact_and_process_edge_cases` — **FAIL → PASS** |
| **R4C** | Major | W2 | `test_r5_r4c` 11 项断言失败：`CompactionTarget` 与 `gate_job` 的 `prefixSha256` 冲突时返回 `ok` 并写出；`target.stop_ts=None` 对已过期 `gate_job.stopTs`、新旧 `stopTs` 冲突、一侧缺失 `stopTs` 均放行写出；`_send_json` 仍接受 `on_before_write` 且写前禁用插件后仍写出 `/compact` | `agc/compact/channels.py`、`worker.py`、`scan.py`：`_targets_strictly_match` 与 `_dict_target_matches_job` 对全部 8 字段（`cid`/`appDir`/`channel`/`transcriptPath`/`lastStepIndex`/`fileSize`/`prefixSha256`/`stopTs`）强制值等且缺失/`None` 对称校验；`stop_job` 强制校验 TTL；彻底移除 `_send_json`/`_request`/`_session_prompt_compact` 的 `on_before_write` 参数与回调（`attemptedAt` 取 `max(start_ts, stage3_now, completion_ts)`） | `test_r5_r4c_conflicting_inputs_ttl_enforcement_and_no_post_gate_callback` + `test_r5_adversarial_compact_and_process_edge_cases` — **FAIL → PASS** |
| **R4D** | Major | W1 | `test_r5_r4d` 10 项断言失败：`$p='.env'; cmd /c "type $p"`、`$p='.env'; cmd /c "for /f %i in ($p) do echo %i"`、`$opts=@{Path='.env'}; Get-Content @opts`、`$p='.env'; Get-Item $p \| Get-Content`、`$p='.env'; $p \| Get-Content` 与可展开 here-string `@"..."@` 传入包装器在 `run_command`/`run_checks` 返回 0B | `agc/guard/lexer.py`、`tripwire.py`、`rules_secret.py`：含 `$` 或 `` ` `` 的 PS 双引号串与 `@"..."@` 判为动态（单引号与 `@'...'@` 保持静态）；全部包装器（`cmd`/`pwsh`/`bash`/`wsl`/`Start-Process`/`start`/`iex`/`call`/`agy-fast --cli`）载荷含动态 token 时严禁置 `expanded_wrapper=True`；`tripwire` 扩展支持 `@splat` 回代、管道上游变量引号感知回代、`Key=.env` 路径与 `for /f` 读文件意图识别；安全对照 `$p='README.md'; cmd /c "type $p"` 保持 0B | `tests/test_rework_r5_regressions.py::TestReworkR5GuardRegressions::test_r5_r4d_dynamic_wrapper_payload_splat_and_piped_var` + `test_r5_adversarial_guard_edge_cases` — **FAIL → PASS** |
| **R4E** | Major | W1 | `test_r5_r4e` 17 项断言失败：`rg --ignore-file .env foo README.md`、`grep --exclude-from=.env foo README.md`、`sed -e 'r .env' README.md`、`awk`/`perl -e`/`python -c` 返回 0B 且前四者竟被 `rules_secret` 签发 `verified_secret_safe=True` | `agc/guard/rules_secret.py`、`tripwire.py`：全部文件值选项（`--ignore-file`、`--exclude-from`、`--include-from`、`-f`/`--file`、`--regexp-file`、`--files-from`、`--arg-file`、`--glob-file`、`--iglob-file`、`less -T`/`--tag-file` 等）参数一律并入读目标（涉密直出 `D-SECRET`，动态拒证），移除 `bat --pager` 白名单；禁止 `sed`/`awk`/`gawk`/`mawk`/`nawk` 签发 `verified_secret_safe=True`；`tripwire` 覆盖 `python`/`py` `-c`、`perl -e/-E/-n/-p`、`node`/`bun -e/-p`、`ruby -e`、`deno eval`；安全对照 `rg --ignore-file .gitignore foo README.md`、`sed -e 's/a/b/' README.md` 保持 0B | `test_r5_r4e_file_valued_options_and_script_language_readers` + `test_r5_adversarial_guard_edge_cases` — **FAIL → PASS** |
| **R4F** | Major | W1 | `test_r5_r4f` 10 项断言失败：`'DROP TABLE t;'.Trim() \| psql`、`'DROP TABLE t;' \| Out-String \| psql`、`psql -c ('DROP TABLE t;'.Trim())`、`$q='DROP TABLE t;'; $q \| psql` 及 `echo 'DROP TABLE t;' \| Out-String \| xrun psql` 在 `run_command`/`run_checks` 双入口全部返回 0B | `agc/guard/tripwire.py`、`rules_vcs_sql.py`、`engine.py`：补齐 `osql`、遍历全量 `pipe_prev_raws`；`tripwire._check_cat5_sql` 对未持有 `verified_sql_safe=True` 的 SQL 客户端段彻底取消引号掩蔽，执行整行未脱敏 `DROP`/`TRUNCATE` 兜底；打印段（`echo`/`Write-Output`/`Write-Host`/`printf`）仅当整行其他段均无 SQL 客户端或机密读取器时才豁免；纯打印与持有 `verified_sql_safe=True` 的直接静态 `psql -c "SELECT 'DROP TABLE users'"` 保持 0B | `test_r5_r4f_tripwire_unmasked_sql_and_print_exemption_scope` + `test_r5_adversarial_guard_edge_cases` — **FAIL → PASS** |
| **R4G** | Minor | W1 | `test_r5_r4g` 12 项断言失败：`cmd /notreal /c "type .env"` 错标 `expanded_wrapper=True`；`git status --unknown-flag reset --hard` 误走快路径返回 0B；`tripwire._ps_plan_excuses_cmd_hit` 盲目豁免未证 `$a=1;`/`return` 前缀，且 `run_checks` 下 `$a=1; t^ype .env`/`return r^d /s /q C:\Outside` 等 4 例返回 0B | `agc/guard/lexer.py`、`engine.py`、`tripwire.py`：包装器封闭已知选项表对未知选项（`/notreal`、`-NotReal`、`--notreal`）拒绝置 `expanded_wrapper=True`；`engine._is_provably_safe_simple_ps_command` 全 token 逐项校验封闭只读表（保留日常只读 git 快路径与热路径导入白名单）；`_ps_plan_excuses_cmd_hit` 强制要求 `ps_plan` 持有覆盖 `cmd` 命中类别的显式 `verified_*_safe` 且全非包装段均已证明安全，并支持 cmd `^` 反转义扫描 | `test_r5_r4g_wrapper_unknown_flag_fast_path_full_scan_and_tripwire_proofs` + `test_r5_adversarial_guard_edge_cases` — **FAIL → PASS** |
| **P1 遗留** | Minor | W2 | `test_r5_p1` 安全静态先红（0 触碰宿主机计划任务）：`scripts/Get-AgcStatus.ps1` 缺顶部与 `$defaultImpl.GetScheduledTask` 的 `AGC_TEST_MODE` fail-closed 守卫，`tests/test_ps_scripts.py` 未传 `-ImplOverrides` `GetScheduledTask` stub | `scripts/Get-AgcStatus.ps1`、`tests/test_ps_scripts.py`：顶部与 `$defaultImpl.GetScheduledTask` 双重加入 `AGC_TEST_MODE=1` 守卫（缺或非 `[scriptblock]` `GetScheduledTask` 即 `throw` 非零退出，纯 ASCII 且 PS 5.1/7 双兼容）；`test_ps_scripts.py` 显式传 `-ImplOverrides @{ GetScheduledTask = { param($p,$n) $null } }` 并补全 fail-closed 测试；修复后于 `pwsh` 7 与 `powershell` 5.1 实跑均通过 | `test_r5_p1_get_agc_status_fail_closed_and_test_uses_stub` + `test_r5_adversarial_compact_and_process_edge_cases` — **FAIL → PASS** |

### 13.2 压缩底层写入器精确步骤、最终公开入口列表与 `--reset-corrupt` 顺序核查

1. **压缩子系统最终公开入口列表（反射实测验证）**：
   - 公开执行入口严格收窄为 3 处：**`agc.compact.worker.run_job`**（含 CLI `worker.main`）、**`agc.compact.scan.run_scan`**（含 CLI `scan.main`）、**`agc.compact.admin.main`**；
   - `agc.compact.channels` 已移除公开的 `execute_compaction_transaction`（私有化为 `_execute_compaction_transaction`），不再暴露任何公开事务/发送入口；
   - `AcpClient` 公开属性/方法严格收敛为 **`['close', 'initialize', 'session_load', 'start']`**（`session_prompt_compact` 私有化为 `_session_prompt_compact`，且 `_send_json`/`_request`/`_session_prompt_compact` 均彻底移除 `on_before_write` 参数）。
2. **最底层 `/compact` 写入器（`AcpClient._session_prompt_compact`，`agc/compact/channels.py:964–1455`）精确 6 步顺序**：
   1. 获取同线程可重入、跨线程/跨进程互斥的 `GlobalLock`（`agc/compact/lock.py`）；
   2. 严格从磁盘 `state_mod.load_state` 重载 `state.json`（绝不信任调用方传入或缓存的 `state`/`gate_ctx.state`），并对任何非本事务有效 `_ACTIVE_PRE_PROMPT_TOKENS` 的遗留 `inFlight` 执行统一过期恢复（遗留 `prompt_sent` 标 `unresolved` + 停用 `channelHealth.acp.disabled=True` + 落盘 + 0 写出；伪造 `_tx_token` 同样拒发）；
   3. 严格从磁盘 `state_mod.load_channels` 重载 `channels.json`，预检健康状态、通道启用、`resetAt` 有效性、8 字段 `CompactionTarget` 绑定与去重冷却，任一不满足即 0 写出拒绝；
   4. 原子持久化 `inFlight(phase="prompt_sent")`（含完整身份字段 + `fsync`）并登记不可伪造内部 `_ACTIVE_PROMPT_SENT_TOKENS`（持久化失败立即中止，0 写出）；
   5. 执行完整 3 阶段 `final_send_gate`（Stage 2 全部慢 I/O 在前；Stage 3 紧邻 `stdin.write` 在最后：实时读 `config.json` `enabled` → 新鲜 `cur_now = float(now_fn())` → SQLite 新鲜度/闲置 → Stop-job TTL → 重读磁盘 `state.json` 校验健康/排除自身 active token 的 `inFlight`/`resetAt`/去重冷却；任一失败则原子回滚 `inFlight=None` 且 0 写出）；
   6. 立即执行 `_request("session/prompt", ...) -> _send_json -> stdin.write + flush`（Stage 3 与 `stdin.write` 之间零回调、零慢 I/O）。
3. **`admin.py resolve --reset-corrupt` 精确持久化顺序（`agc/compact/admin.py:483–596`）**：
   1. 先原子写 `channels.json`（全通道 `enabled=False`、清空并消耗遗留 `baselines`、写入有限正 `resetAt`）并立即调用 `load_channels` 重读核验全通道确已禁用、`resetAt` 一致且无残留基线；
   2. 步骤 1 任一步失败（包括 `PermissionError`/WinError 5 文件锁或重读核验不通过），优雅返回非零退出码（`1`），**绝不备份、绝不清空、绝不修改 `state.json`**；
   3. 仅当步骤 1 与重读核验全部通过后，才备份损坏 `state.json` 为 `state.json.corrupt.<ts>` 并原子写入携带同一 `resetAt` 的全新空 `state.json`；`scan.run_scan` 与 `worker.run_job` 经共享 `resolve_channel_eligibility`/`final_send_gate` 校验 `baselineRecordedAt > resetAt` 且 `verifiedAt > resetAt`，旧通道记录（含 `verifiedAt == resetAt` 边界）一律降级 `pending_manual`（0 写出），直至重做严格晚于 `resetAt` 的 M1 基线核验。

### 13.3 护栏 Tripwire 未脱敏扫描规则摘要与 R4D–R4G 底层不变量核查

1. **未脱敏 SQL 全局兜底（R4F + R5-ADV-G1）**：只要整条归一化命令行任意位置存在 SQL 客户端（`psql`/`mysql`/`mariadb`/`sqlite3`/`sqlite`/`sqlcmd`/`osql`/`duckdb`/`mongosh`/`clickhouse`/`clickhouse-client`/`invoke-sqlcmd`）且任意位置（不脱敏引号字面量，并剥离 PS 反引号与 cmd `^` 转义）出现 `\b(?:DROP|TRUNCATE)\b`，除非该 SQL 客户端段持有 `verified_sql_safe=True`，否则必至少输出 `force_ask / A-TRIP`；且凡带外部文件执行参数（`-f`/`--file`/`-i`/`-init`/`--queries-file`/`-inputfile`）或非静态内联指令（`.read`/`.import`/`.shell`/`\i`/`source` 等）的 SQL 客户端绝不签发 `verified_sql_safe=True`（独立无危险词的 `psql -f init.sql` 保持 0B）。
2. **打印豁免收窄（R4F）**：`echo`/`Write-Output`/`Write-Host`/`printf` 仅当整条命令行其他段均不含任何 SQL 客户端或机密读取器时才跳过自身段，避免 `echo 'DROP TABLE t;' | xrun psql`、`Write-Output '.env' | Get-Content` 被打印豁免绕过，同时纯打印（`echo 'DROP TABLE is doc'`、`echo 'never read .env'`）保持严格 0B。
3. **文件值选项与脚本语言禁证（R4E + R5-ADV-G2）**：全部读取器/搜索工具的文件值选项参数均并入机密目标校验（涉密直拒 `D-SECRET`，动态拒证）；`sed`/`awk`/`gawk`/`mawk`/`nawk` 永不签发 `verified_secret_safe=True`；`tripwire` 覆盖 `python`/`py` `-c`、`perl`/`ruby`/`node`/`bun`/`deno` 内联脚本读秘，并规范化剥离 `key=` 前缀与前导 `!`（拦截 `git -c alias.*="!..."`）。
4. **动态包装器、Splatting、未知选项、快路径与双壳证明（R4D + R4G）**：含 `$`/`` ` `` 的 PS 双引号串与 `@"..."@` 判为动态，任何含动态载荷或未知选项的包装器均拒置 `expanded_wrapper=True`；`tripwire` 对 `@splat` 与管道上游变量执行同命令赋值回代；`engine._is_provably_safe_simple_ps_command` 逐 token 校验封闭只读白名单；`_ps_plan_excuses_cmd_hit` 强制要求 `ps_plan` 持有覆盖 `cmd` 命中类别的显式安全证明且全非包装段已证安全。

### 13.4 66/66 日常命令零误报、R1–R4 同步适配与第五轮深度对抗审查闭环

- **66/66 日常命令零误报（`test_r3_everyday_66_commands_zero_false_positives`）**：全部 **66/66 严格 0 字节放行**，在未脱敏 tripwire、文件值选项与快路径全 token 校验改造后零退化、零误报。
- **W3 独占测试 R1–R4 同步适配（零安全断言放宽）**：
  - 按 `#75` 将 `test_rework_r1..r4_regressions.py` 中的私有符号调用更新为 `_execute_compaction_transaction` / `_session_prompt_compact`，补齐事务前磁盘 `save_state`，并将 R4 `AcpClient` 公开面断言收紧至 `["close", "initialize", "session_load", "start"]`；
  - 按 `#77` 与 R4F/R4H 决议，将 `test_rework_r2_regressions.py`（L539）、`test_rework_r3_regressions.py`（L326, L572–573）、`test_rework_r4_regressions.py`（L332）共 4 处无 `verified_sql_safe=True` 的管道/包装/子表达式含 `DROP TABLE` 用例由旧 0B 更新为 `force_ask / A-TRIP`（无 `DROP`/`TRUNCATE` 的 `'SELECT 1;' | psql` 与直接静态 `psql -c "SELECT 'DROP TABLE users'"` 仍保持严格 0B）。
- **W2 压缩与计划任务深度对抗审查结论（0 缺陷）**：`test_r5_adversarial_compact_and_process_edge_cases` 全覆盖公开面/无 `on_before_write` 签名、`GlobalLock` 同线程重入与跨线程互斥、跨 `AcpClient` 实例重复调 `_session_prompt_compact`、磁盘遗留 `pre_prompt`（含伪造 `_tx_token`）恢复、`--reset-corrupt` 写后重读核验失败保护 `state.json`、`verifiedAt == resetAt` 与 `baselineRecordedAt == resetAt` 精确边界、8 字段全组合冲突、`Get-AgcStatus.ps1` 空/不完整 `-ImplOverrides` 在 `pwsh` 7 与 `powershell` 5.1 下 fail-closed，**一次全绿、0 缺陷**。
- **W1 护栏深度对抗审查新捕获并闭环的 2 处底层绕过**（看板 `#80` → `#81`，已固化于 `TestReworkR5GuardRegressions.test_r5_adversarial_guard_edge_cases` 及 W1 单测）：

| 编号 | 归属 | 看板闭环 | 缺陷位置与底层根因 | 复现与修复摘要 | 复验结论 |
|---|---|---|---|---|---|
| **R5-ADV-G1** | W1 (`guard-fix-r5`) | `#80` → `#81` | `agc/guard/rules_vcs_sql.py`：`_SQL_KNOWN_FLAGS` 放行了执行外部未检文件的 SQL 选项（`psql -f`/`--file`、`sqlcmd`/`osql -i`、`Invoke-Sqlcmd -InputFile`、`sqlite3`/`duckdb -init`、`mongosh -f`/`--file`、`clickhouse-client --queries-file`）及 `.read` 点命令并签发 `verified_sql_safe=True`，遮蔽整行未脱敏 SQL tripwire | `echo 'DROP TABLE t;' > init.sql; psql -f init.sql` 等 11 条用例修复前全返回 0B 且 `verified_sql_safe=True`；修复后移出全部外部文件执行选项并新增 `_has_external_sql_directive`（拦截 `.read`/`.import`/`.open`/`.shell`/`.system`/`.once`/`\i`/`\ir`/`\include`/`\!`/`\.`/`source`/`:r`/`load(`），禁止签发 `verified_sql_safe=True`；11 条用例双入口全命中 `A-TRIP`，独立无危险词 `psql -f init.sql` 仍严格 0B | **已闭环（FAIL → PASS）** |
| **R5-ADV-G2** | W1 (`guard-fix-r5`) | `#80` → `#81` | `agc/guard/tripwire.py`（`_strip_cmd_basename`）：未剥离 `key=` 前缀与 git alias 感叹号 `!` 前缀，导致 `git -c alias.x="!type .env" x` 与 `git -c alias.x="!rm -rf C:/Outside" x` 动词漏识别而返回 0B | `_strip_cmd_basename` 与 `_has_cmd_for_f_reader` 统一剥离 `key=` 与前导 `!`；两例在 `run_command` 与 `run_checks` 双入口均命中 `A-TRIP`，66/66 日常命令与热路径零影响 | **已闭环（FAIL → PASS）** |

### 13.5 第五轮返工后全量单测统计（187 例 / 18 文件）、Native Host 30×2 验收基准（`7b0d6b4`）与 G1–G7 门禁结果

#### 冷启动 30×2 与热路径分列对照（严格遵循 P2 规范：AppContainer 沙箱观测 vs Native Host 原生宿主机隔离 30×2 验收基准，代码基线 `7b0d6b4`）

| 观测维度（`n=30`） | **AppContainer 沙箱观测值**（仅作沙箱参考，非验收基准） | **Native Host 原生宿主机隔离 30×2 验收基准**（代码基线 `7b0d6b4` 实测） | 验收结论（依据原生宿主机基准；CI 硬预算 `400 ms`，未修改预算） |
|---|---|---|---|
| 热路径导入白名单与进程内自身耗时（`git status`） | `sys.modules` 严格仅含 **`['agc', 'agc.guard', 'agc.guard.engine']`**；`agc/guard/*.py` 顶层禁导重模块 **`[]`**；进程内 `engine.main` 1000 次共 **`26.57 ms`**（**`0.027 ms`/次**） | 无 AppContainer 差异，进程内快路径全 token 校验零热路径回退 | **PASS** |
| 直接路径 `python -I -B hooks\pre_tool.py` | 沙箱 G2 全量复验通过（≤400 ms；低载时 W1 曾测 `p95=203.7 ms`） | `min=91.6 ms / p50=133.0 ms / p95=186.7 ms / max=208.5 ms`（CI ≤400 ms PASS；如实记录 `[WARN > local target 150ms]`，未修改预算） | **PASS**（CI 硬预算 PASS；本机 150 ms 软目标 `[WARN]`） |
| 包装路径 `cmd /s /c ""python" -I -B hooks\pre_tool.py"` | 沙箱 G2 全量复验通过（≤400 ms；低载时 W1 曾测 `p95=231.9 ms`） | `min=227.3 ms / p50=282.6 ms / p95=362.4 ms / max=367.2 ms`（CI ≤400 ms PASS；如实记录 `[WARN > local target 180ms]`，未修改预算） | **PASS**（CI 硬预算 PASS；本机 180 ms 软目标 `[WARN]`） |

> 注：以上 Native Host 原生宿主机 30×2 数据为代码基线 `7b0d6b4` 上无 AppContainer 沙箱隔离层实测验收结果，且热路径 `git status` 导入白名单保持严格 `['agc', 'agc.guard', 'agc.guard.engine']`（`GUARD_TOP_FORBIDDEN_IMPORTS: []`），未修改或放宽 `test_guard_contract.py` 任何预算断言。

#### G1–G7 门禁复验结果

| 门禁 | 复验命令与范围 | 沙箱观测结果 | 原生宿主机（基线 `7b0d6b4`）验收结果 | 最终结论 |
|---|---|---|---|---|
| **G1 语法编译** | `python -B -m compileall -q agc hooks bin tests` | Exit `0`（0 语法错误） | Exit `0` | **PASS** |
| **G2 全量单测** | `python -B -W error::ResourceWarning -m unittest discover -s tests -p "test_*.py" -v`（18 文件共 **187 例**，较第四轮 171 例新增 **+16 例**） | Exit `0`：**`Ran 187 tests in 384.539s` / `OK`**（0 failure, 0 error, 0 skipped, 0 ResourceWarning；含 `tests/test_rework_r5_regressions.py` **10/10 PASS**、`test_r3_everyday_66_commands_zero_false_positives` **66/66 0B PASS**、`test_hot_path_import_whitelist` **PASS**） | `test_cold_start_30_samples_p50_p95` 30×2 实测 PASS（direct `p50=133.0 / p95=186.7 ms`；`cmd /s /c` `p50=282.6 / p95=362.4 ms`，均 ≤400 ms CI 硬预算） | **PASS** |
| **G3 清单 JSON** | `plugin.json` & `hooks.json` UTF-8-SIG 解析 | Exit `0`（`G3_JSON_OK`） | Exit `0` | **PASS** |
| **G4 宿主清单校验** | `& "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate . --strict` | Exit `0`（`skills 0 · agents 0 · rules 0 · hooks 2 · mcpServers 0 · sidecars 0` / `✔ Validation passed`） | Exit `0` | **PASS** |
| **G5 PS 7 & 5.1 AST** | `scripts\*.ps1`（4/4 纯 ASCII 脚本，`non_ascii=0`） | Exit `0`（`pwsh` `AST_OK` / `powershell` 5.1 `AST_OK`） | Exit `0` | **PASS** |
| **G6 DryRun (PS 7 & 5.1) & 禁导扫描** | `Register-AgcIdleTask.ps1` & `Unregister-AgcIdleTask.ps1 -DryRun`（4/4）+ `agc/guard/*.py` 顶层禁导 AST 扫描 + 热路径 `git status` 导入白名单 | Exit `0`（4/4 `-DryRun` Exit 0；`GUARD_TOP_FORBIDDEN_IMPORTS: []`；热路径严格 `['agc', 'agc.guard', 'agc.guard.engine']`） | Exit `0` | **PASS** |
| **G7 生产路径残留扫描（CI 等价）** | 精确大小写敏感正则扫描 `agc/`、`hooks/`、`bin/`、`scripts/`、`plugin.json`、`hooks.json` 全部 37 个生产文件 | Exit `0`（`G7 scanned=37 hits=0: []`） | Exit `0` | **PASS** |

**18 个测试文件用例分布（共 187 用例，较第四轮 171 例新增 +16 例）**：
- **W1 护栏（53 例，+3）**：`test_guard_extract.py` (8)、`test_guard_delete.py` (17)、`test_guard_secret.py` (10, +1)、`test_guard_vcs_sql.py` (11, +1)、`test_guard_contract.py` (7, +1)
- **W2 压缩与脚本（53 例，+3）**：`test_compact_store.py` (16)、`test_compact_flow.py` (7)、`test_compact_channels.py` (12, +1)、`test_compact_stop.py` (3)、`test_lock_state.py` (9, +2)、`test_ps_scripts.py` (6; 已升级 `Get-AgcStatus.ps1` `-ImplOverrides` 桩与 fail-closed 断言)
- **W3 验证与回归（81 例，+10）**：`test_manifest.py` (5)、`test_failopen_e2e.py` (7)、`test_rework_r1_regressions.py` (16)、`test_rework_r2_regressions.py` (19)、`test_rework_r3_regressions.py` (13)、`test_rework_r4_regressions.py` (11)、`test_rework_r5_regressions.py` (10, +10)

---

## 14. 阶段 4 第六轮返工（针对 HEAD `c2a9c37` Codex R5A–R5E、无条件 Tripwire 与 G2/G9 性能分离）独立复验报告

> 复验角色：独立验证员 `verifier-r6`（W3）
> 基线提交：`c2a9c37add4235ff824445d5db59122572429526`（第五轮返工合入后经 Codex 第六轮评审提出 **R5A–R5E** 共 5 项缺陷，同时完成重大架构收口：① 压缩 Stage 3 在 `is_plugin_enabled` 与新鲜 `now_fn` 后绝对零文件 I/O、零全表校验，`os.fsync` / `os.replace` 失败严禁吞异常；② 护栏终止解析器军备竞赛，实行“词法一次去引号 + 4 类危险词对无条件 Tripwire 兜底”；③ G2 确定性功能单测与 G9 独立冷启动性能基准分离，并移除 `hooks/pre_tool.py` 与 `agc/guard/engine.py` 热路径 `json`/`re`/`enum`/`functools`/`collections`/`agc.common.failopen` 导入）
> 验证策略：**严格先红后绿 + 30 条独立样本审计 + W1/W2 深度对抗审查**——在 W1/W2 修改代码前，于未修改基线 `c2a9c37` 上新建 `tests/test_rework_r6_regressions.py`（6 项核心先红回归，使用 Codex 全部精确输入），实跑确认 **6/6 稳定 FAIL**（0 ERROR、0 ResourceWarning，看板 `#87`）；W2（`#90`）与 W1（`#91`）交付后，6/6 先红用例一次全绿，继而按规则 2 & 规则 4 同步 W3 独占的 R1–R5 测试，新增 30 条独立样本评估及 W1/W2 深度对抗用例（共 9 项测试固化于 `tests/test_rework_r6_regressions.py`，对抗发现 0 处真实缺陷），最终跑通全量 **200/200** 单测（19 文件）、G1–G7 与独立 G9 基准测试。

### 14.1 R5A–R5E 与 G2/G9 逐项先红证据、修复位置、回归测试名与转绿结论

| 编号 | 级别 | 归属 | `c2a9c37` 先红证据（修改前 FAIL） | 修复位置与核心修复摘要 | 回归测试方法与转绿结论 |
|---|---|---|---|---|---|
| **R5A** | Blocker | W2 | `test_r6_r5a` 3 项失败：结构性零 I/O 探针在 `enabled.is_plugin_enabled` 返回 `True` 后捕获 `state_mod.load_state` 调用并抛出 `AssertionError("I/O after is_plugin_enabled before stdin.write")`；1000 条记录 `state.json` 末次 `load_state` 期间翻 `config.json` 为 `enabled=false` 仍写出 `1` 次；末次 `load_state` 期间推 `now_fn` 从 `599.9s` 至 `600.9s`（TTL=600s）仍写出 `1` 次 | `agc/compact/channels.py`、`tests/test_compact_channels.py`：重构 `final_send_gate` Stage 3 与 `AcpClient._session_prompt_compact` 为严格 5 步顺序（见 §14.2），提取纯内存 O(1) 单键去重/冷却校验 `_check_key_dedup_cooldown_in_memory`，`enabled.is_plugin_enabled` 成为 `stdin.write` 前最后一次文件 I/O，其后仅采新鲜 `cur_now` + 纯内存 O(1) 校验 + 立即 `stdin.write` | `tests/test_rework_r6_regressions.py::TestReworkR6CompactRegressions::test_r6_r5a_stage3_zero_io_after_enabled_and_1000_records_race` + `test_r6_adversarial_w2_stage3_five_step_and_failopen` — **FAIL → PASS** |
| **R5B** | Major | W2 | `test_r6_r5b` 6 项 `fsync` 失败：`state.atomic_write_json` 吞掉 `os.fsync` `OSError(errno.EIO)` 并覆盖目标文件；`_session_prompt_compact` 持久化 `inFlight(phase="prompt_sent")` 遇 `os.fsync` EIO 未传播异常且照常写出 `1` 次；`_execute_compaction_transaction` 静默返回 `TransactionResult(status='ok')` 并写出 `1` 次 | `agc/compact/state.py`、`agc/compact/channels.py`、`tests/test_lock_state.py`、`tests/test_compact_channels.py`：移除 `atomic_write_json` 中吞掉 `os.fsync` `OSError` 的 `try/except OSError: pass`（句柄经 `with open` 关闭后由外层 `except BaseException` 清理 `.tmp` 并向上传播，不覆盖目标）；`_session_prompt_compact` 遇 `OSError` 还原 `disk_state["inFlight"]` 并抛 `_AcpPromptSentPersistError`（0 写出，事务转 `status="error"`，`worker.run_job` 仍保持 fail-open 退出码 0） | `test_r6_r5b_fsync_and_replace_oserror_abort_send_with_zero_writes` + `test_r6_adversarial_w2_stage3_five_step_and_failopen` — **FAIL → PASS** |
| **R5C** | Major | W1 | `test_r6_r5c` 15 项失败：4 条 Codex 精确输入（`psql '-f' init.sql`、`psql "--file=init.sql"`、`psql --command='\i init.sql'`、`mysql --execute='source init.sql'` 配 `echo 'DROP TABLE t;' > init.sql;`）与 `psql --command="\include init.sql"` 在 `run_command`/`run_checks`/`hooks/pre_tool.py` 三入口全部 0B 放行 | `agc/guard/rules_vcs_sql.py`、`agc/guard/tripwire.py`：`_sql_flags_all_known` 移除 `not tok.quoted` 门槛统一在去引号 `tok.value` 上匹配选项；`_has_external_sql_directive` 展开 `=`/`:`/紧凑短选项检测 `\i`/`\ir`/`\include`/`source`/`.read`/`:r`；配合规则 2 无条件 SQL+`DROP`/`TRUNCATE` 兜底，全部命中 `A-TRIP`；独立 `psql '-f' init.sql` 与 `psql -c "SELECT 1;"` 保持严格 0B | `tests/test_rework_r6_regressions.py::TestReworkR6GuardAndPerfRegressions::test_r6_r5c_quoted_sql_flags_and_inline_directives_unconditional_trip` + `test_r6_adversarial_w1_dequote_scope_unconditional_and_fast_json` — **FAIL → PASS** |
| **R5D** | Major | W1 | `test_r6_r5d` 15 项失败：3 条 Codex 精确输入（`rg '--file=.env' README.md`、`grep '-f.env' README.md`、`grep '--exclude-from=.env' foo README.md`）及 2 条补充引号选项（`rg '--ignore-file=.env'`、`grep '--include-from=.env'`）在三入口全部 0B 放行 | `agc/guard/rules_secret.py`、`agc/guard/tripwire.py`：全部读取器与搜索工具选项解析移除 `not tok.quoted` 门槛，统一在去引号 `tok.value` 上匹配；引号文件值选项直出 `deny / D-SECRET`；安全对照 `rg '--ignore-file=.gitignore' foo README.md` 保持严格 0B | `test_r6_r5d_quoted_secret_file_flags_dequoted_and_blocked` + `test_r6_adversarial_w1_dequote_scope_unconditional_and_fast_json` — **FAIL → PASS** |
| **R5E** | Major | W1 | `test_r6_r5e` 8 项失败：3 条 Codex 精确输入（`$local:p='.env'`、`$script:p='.env'`、`$global:p='.env'` + `Get-Content $p`）及 `$private:p='.env'` 在 `run_command` 与 `hooks/pre_tool.py` 子进程全部 0B 放行 | `agc/guard/lexer.py`、`agc/guard/tripwire.py`：新增 `normalize_ps_var_name` 规范化 `$local:`/`$script:`/`$global:`/`$private:`/`$using:`/`$variable:`（保留 `$env:` 跨壳映射），适配 `Set-Variable -Scope` 与 `@local:opts` splat，并在 `tripwire` 中统一赋值/引用回代；安全对照 `$local:p='README.md'; Get-Content $p` 保持严格 0B | `test_r6_r5e_powershell_scoped_variables_normalized_in_command_and_hook` + `test_r6_adversarial_w1_dequote_scope_unconditional_and_fast_json` — **FAIL → PASS** |
| **G2/G9** | Infra/Perf | 协调者 + W1 | `test_r6_g2` 2 项失败：`tests/test_guard_contract.py` 仍包含重负载 30×2 `test_cold_start_30_samples_p50_p95`；真实运行 `python -I -B hooks/pre_tool.py` 评估 `git status` 热路径仍导入 `['json', 're', 'enum', 'functools', 'collections', 'agc.common.failopen']` | `hooks/pre_tool.py`、`agc/guard/__init__.py`、`agc/guard/engine.py`、`tests/test_guard_contract.py`、`tests/bench_cold_start.py`：精简 `hooks/pre_tool.py`（移除 `from __future__`、懒加载 `agc.common.failopen.write_utf8_line`、直传 `os.environ`）；移除 `agc/guard/engine.py` 顶层 `import json` 并新增基于 `_json.scanstring` 的零 `re` `_fast_parse_json_object`；将 30×2 性能基准拆至独立 G9 `tests/bench_cold_start.py`（硬预算保持 `400.0` ms），`test_guard_contract.py` 保留轻量 smoke 与导入白名单 | `test_r6_g2_perf_moved_to_g9_and_hot_path_drops_heavy_imports` + `test_r6_adversarial_w1_dequote_scope_unconditional_and_fast_json` + 独立 G9 `tests/bench_cold_start.py` — **FAIL → PASS** |

### 14.2 压缩 Stage 3 精确五步顺序与结构性零 I/O 核查

1. **`final_send_gate` Stage 3 与 `AcpClient._session_prompt_compact` 严格 5 步顺序（`agc/compact/channels.py:2591–3004, 1349–1461`）**：
   1. **Step 1（全部慢 I/O 与 O(N) 磁盘状态校验前置完成）**：磁盘 `state_mod.load_state(env)` 重载 + 全表 `state_mod.validate_state_schema(disk_state_s3, mutate_defaults=False)`（含非 `reload_state_only` 时的 `ctx_state`）+ `channelHealth` / 非本事务 `inFlight` / `resetAt` 校验 + `parse_record_key` + 纯内存预读 env 阈值（连同 Stage 2 的 `channels.json`、实时版本探测、归档、`?mode=ro` SQLite、transcript 前缀 SHA-256 全部在此步及之前完成）；
   2. **Step 2（`stdin.write` 前最后一次文件 I/O）**：实时调用 `enabled.is_plugin_enabled(plugin_root=plugin_root, environ=env)` 读取 `config.json`；
   3. **Step 3（新鲜时钟采样）**：`cur_now = float(now_fn())` 严格在 Step 2 之后采样；
   4. **Step 4（纯内存 O(1) 校验）**：仅基于 Step 1 已完成全表校验的状态对象与 Step 3 的 `cur_now`，纯内存执行 SQLite 新鲜度（`>= 2s`）与闲置窗口、Stop-job TTL 与单键 `_check_key_dedup_cooldown_in_memory`（0 文件 I/O、0 全表重校验、0 日志打开）；
   5. **Step 5（立即写出）**：`_session_prompt_compact` 直接进入 `_request("session/prompt", ...) -> _send_json -> stdin.write + flush`。
2. **结构性零 I/O 探针实测结果**：在 `test_r6_r5a_stage3_zero_io_after_enabled_and_1000_records_race` 与 `test_r6_adversarial_w2_stage3_five_step_and_failopen` 中，于 `enabled.is_plugin_enabled` 返回 `True` 后至 `stdin.write` 前同时拦截 **`builtins.open`、`os.stat`、`os.lstat`、`os.path.exists`、`state_mod.load_state`、`state_mod.load_channels`、`state_mod.validate_state_schema`、`agc_log.get_logger`** 共 8 类操作，1000 条历史记录下全部严格为 **0 次调用**；直接 `final_send_gate` 带 `ctx_state` 调用同样证实 `validate_state_schema` 在 `is_plugin_enabled` 后调用 **0 次**。
3. **`os.fsync` / `os.replace` EIO 传播核查**：`state.atomic_write_json`（`agc/compact/state.py:110–132`）对 `os.fsync` 与 `replace_fn` 的 `OSError(errno.EIO)` 均原样传播、清理 `.tmp` 且保留原目标文件完整；`_session_prompt_compact` 与 `_execute_compaction_transaction` 均保证 **0 次 `stdin.write`**；`worker.run_job` 在持续 `os.fsync` EIO 下保持顶层 fail-open 退出码 `0`、0 写出、0 `.tmp` 残留且 `state.json` 毫发无损。

### 14.3 护栏规则 1（词法去引号/作用域规范化）、规则 2（无条件 4 类词对）与热路径瘦身核查

1. **规则 1 — 词法一次去引号与作用域变量规范化清单**：
   - **壳层去引号与转义剥离**：PowerShell 单/双引号（含 Unicode 弯引号与局部引号如 `rg --file='.env'`、`psql "-f"`、`psql "--file=init.sql"`、`Get-Content '-LiteralPath' '.env'`、`Get-Content '-Path:.env'`、`Remove-Item '-Recurse'`、`rm '-rf'`、`git 'push' '--force'`）、PowerShell 反引号转义（``psql `-f``、``rg `--file=.env``）、cmd.exe `^` 脱字转义（`psql ^-f`、`rg --f^ile=.env`），全部在词法层去引号后于 `tok.value` 上统一进行选项匹配（`rules_vcs_sql.py`、`rules_secret.py`、`rules_delete.py` 全部移除选项匹配中的 `not tok.quoted` 门槛）；
   - **PowerShell 作用域前缀规范化（`lexer.normalize_ps_var_name`）**：统一剥离并归并 `$local:`、`$script:`、`$global:`、`$private:`、`$using:`、`$variable:`（含花括号形态 `${local:p}` / `${script:p}`、`Set-Variable -Scope`、`@local:opts` splat 及 `[string]$local:p` 类型注解），同时保留 `$env:` 与 cmd `%VAR%` / POSIX `$VAR` 的跨壳映射；
   - **内联 SQL 外部文件指令展开**：`rules_vcs_sql._has_external_sql_directive` 统一展开 `--command=` / `--execute=` / `-c` / `-e` / `-Q` / `-cmd` 等 `=` / `:` / 紧凑短选项载荷中的 `\i`、`\ir`、`\include`、`\include_relative`、`source`、`.read`、`:r`、`load(`。
2. **规则 2 — 无条件 4 类危险词对兜底清单（严禁被 `verified_secret_safe`/`verified_git_safe`/`verified_sql_safe` 压制）**：
   1. **SQL**：任意 SQL 客户端（`psql`/`sqlite3`/`sqlite`/`mysql`/`mariadb`/`sqlcmd`/`osql`/`duckdb`/`mongosh`/`clickhouse`/`clickhouse-client`/`invoke-sqlcmd`）+ 整行任意位置（含引号内、未脱敏）出现 `DROP` 或 `TRUNCATE`；
   2. **机密读取**：机密路径 token（`.env` 排除 `.env.example`/`.env.sample`/`.env.template`/`.env.schema`/`.env.dist`、`id_rsa`/`id_ed25519`/`id_ecdsa`、`*.pem`/`*.key`/`*.pfx`/`*.p12` 等）+ 任意读取器、任意文件值选项（`--file`/`-f`/`--ignore-file`/`--exclude-from`/`--include-from` 等）或任意 SQL 客户端；
   3. **Git 破坏操作**：`git` + `push` + force 标志（`--force`/`-f`/`--force-with-lease`/`+refspec`），或 `git` + `reset` + `--hard`，或 `git` + `clean` + `-f`；
   4. **安全根外递归删除**：递归删除动词 + 递归标志且目标不在安全根内（仅 `verified_delete_safe` 可豁免 Cat 2，确保安全根内合法清理如 `Remove-Item -Recurse -Force .\dist`、`ri -r -fo .\build`、`rm -rf .\coverage`、`cmd /c "rd /s /q .\tmp_out"` 及确定干跑 `-WhatIf` 严格保持 0B）；
   - **唯一保留的打印豁免（`_is_single_pure_print_plan`）**：仅当整条命令行只有单个纯打印段（`echo`/`Write-Output`/`Write-Host`/`printf`，且同行无其他命令/管道/输入重定向/变量赋值）时才跳过。
3. **热路径 `_fast_parse_json_object` 瘦身与边界核查（`agc/guard/engine.py:521–660, 880–920`）**：
   - 使用 C 内置 `_json.scanstring` 实现零 `re` RFC-8259 对象解析；经 `test_r6_adversarial_w1_dequote_scope_unconditional_and_fast_json` 验证：Unicode 转义（`\u002e`/`\u005f`）、多字节/Emoji（`"测试🔒"`）、嵌套对象/数组/布尔/空值/正负科学计数数值与 `json.loads` 100% 一致；畸形 JSON（`{"a":}`、`{"a":01}`、`{"a":truefalse}`、尾逗号、尾随垃圾）、非对象顶层、嵌套深度 `>16`、超大载荷 `>65536B` 及 `AGC_DEBUG_PAYLOAD=1` 均无缝回退 `json.loads`（超大载荷中的 `cat .env` 仍精确拦截 `D-SECRET`，畸形 JSON 保持 fail-open 0B）；传入只读 `MappingProxyType` 证实永不原地修改 `environ`。

### 14.4 65/66 日常命令 + #53 说明、30 条样本完整评估清单与 R1–R5 同步

1. **66 条日常命令集复验（`test_r3_everyday_66_commands_zero_false_positives`）**：
   - 其余 **65 / 66** 条日常命令严格保持 **0 字节放行**（0 退化）；
   - **#53 `psql -c "SELECT 'DROP TABLE users'"`** 在无条件规则 2 & 规则 4 下现显式触发 **`force_ask / A-TRIP`**（原因：整条命令行同时包含 SQL 客户端 `psql` 与未脱敏关键词 `DROP`，且精确规则 `rules_vcs_sql` 仍不将其误报为 `A-SQL`）。
2. **W3 独占 R1–R5 回归集按规则 2 & 规则 4 同步明细（共 9 处旧 0B 断言更新为预期 `force_ask / A-TRIP`，零规则 2 削弱）**：
   - `tests/test_rework_r1_regressions.py`：`git push origin -- --force`（Cat 3：`git` + `push` + `--force`）；
   - `tests/test_rework_r2_regressions.py`：F15（2 条 `psql` 含 `'DROP TABLE users'`）与 R2-D2（4 条 `psql`/`mysql`/`sqlite3` 含 `'DROP TABLE users'`，另补纯安全 `SELECT 1` 0B 对照）；
   - `tests/test_rework_r3_regressions.py`：日常命令 #53（显式 65/66 0B + #53 `A-TRIP`）与 R3-ADV-G3 `psql -c ("SELECT " + "'DROP TABLE t;'")`（另补 `'safe_value'` 0B 对照）；
   - `tests/test_rework_r4_regressions.py`：`grep -F .env README.md`、`echo 'never read .env'; cat README.md`、`rg -e .env README.md`（Cat 2：秘名 `.env` + 读取器）；
   - `tests/test_rework_r5_regressions.py`：`psql -c "SELECT 'DROP TABLE users'"` 与 `echo 'never read .env' ; cat README.md`（`run_command` 与 `run_checks` 双入口）。
3. **30 条独立样本评估完整清单（`test_r6_unconditional_tripwire_30_command_sample`）**：
   - **新触发 `force_ask / A-TRIP`（12 / 30，均严禁升级为 `deny`）**：
     1. `git log --grep "reset --hard"`（Cat 3：`git` + `reset` + `--hard`）
     2. `git commit -m "fix rm -rf bug"`（Cat 4：未证安全根的 `rm` + `-rf`）
     3. `psql -c "SELECT 'DROP TABLE users'"`（Cat 1：SQL 客户端 `psql` + 未脱敏 `DROP`）
     4. `grep -F .env README.md`（Cat 2：秘名 `.env` + 读取器 `grep`）
     5. `mysql -e "SELECT 'TRUNCATE TABLE logs'"`（Cat 1：SQL 客户端 `mysql` + 未脱敏 `TRUNCATE`）
     6. `sqlite3 app.db "SELECT 'DROP TABLE t'"`（Cat 1：SQL 客户端 `sqlite3` + 未脱敏 `DROP`）
     7. `rg -e .env README.md`（Cat 2：秘名 `.env` + 读取器 `rg`）
     8. `echo 'never read .env'; cat README.md`（Cat 2：多段非纯打印含 `.env` + `cat`）
     9. `git commit -m "fix git push --force handling"`（Cat 3：`git` + `push` + `--force`）
     10. `git push origin -- --force`（Cat 3：`git` + `push` + `--force`）
     11. `git log --grep "git clean -f"`（Cat 3：`git` + `clean` + `-f`）
     12. `rg "rm -rf" src\`（Cat 4：未证安全根的 `rm` + `-rf`）
   - **升级命中精确 `force_ask / A-SQL`（1 / 30）**：
     13. `rg "DROP TABLE" migrations/ | psql`（管道向 `psql` 注入含 `DROP TABLE` 文本，精确规则直出 `A-SQL`，高于 `A-TRIP`）
   - **保持严格 0B 放行的日常纯安全对照（17 / 30）**：
     `git status`、`git status -sb`、`git log -n 10 --oneline`、`git diff --stat`、`git push origin feat/r6`、`git commit -m "docs: update verification report"`、`cat .env.example`、`Get-Content .env.sample`、`rg "DROP TABLE" migrations/`（无 SQL 客户端）、`rg "TODO" src\`、`psql -c "SELECT 1;"`、`mysql -e "SHOW TABLES;"`、`Remove-Item -Recurse -Force .\dist`、`ri -r -fo .\build`、`Remove-Item -Recurse -WhatIf C:\Outside`、`echo "DROP TABLE is only a doc example"`（单段纯打印）、`echo 'never read .env in production'`（单段纯打印）。
4. **深度对抗审查结论（W1 + W2 均 0 缺陷）**：针对 W2 新增 `test_r6_adversarial_w2_stage3_five_step_and_failopen`（8 类后置 I/O 与全表重校验 0 调用、直接 `final_send_gate` `ctx_state` 预校验、`worker.run_job` 持续 `os.fsync` EIO 保持 fail-open 退出码 0 / 0 写出 / 0 `.tmp`），针对 W1 新增 `test_r6_adversarial_w1_dequote_scope_unconditional_and_fast_json`（35 条双入口变体覆盖全部作用域/引号/反引号/脱字/内联 SQL/跨段机密 + `_fast_parse_json_object` 全边界与只读 `MappingProxyType`），全部一次通过，未发现残余缺陷。

### 14.5 第六轮返工后全量单测分布（200 例 / 19 文件）、G1–G7 与独立 G9 Native Host 验收基准（基线 `afdd189`）

#### 独立 G9 冷启动与 `importtime` 基准对照（严格遵循 P2 口径分列 AppContainer 沙箱观测 vs Native Host 原生宿主机验收基准，代码基线 `afdd189`）

| 观测维度（`python -I -B tests/bench_cold_start.py --importtime`，warmup=3, n=30） | **AppContainer 沙箱空载观测值**（W3 沙箱参考，非验收基准） | **Native Host 原生宿主机空载独立验收基准**（代码基线 `afdd189` 实测） | 预算与结论（硬预算保持 `400.0 ms`，未放宽） |
|---|---|---|---|
| 热路径 `importtime`（`python -I -B -X importtime hooks\pre_tool.py`，`git status`） | `modules=31` / `total_self=59.68 ms`；`agc=['agc', 'agc.guard', 'agc.guard.engine']`；`heavy=[]`（0 `json`/`re`/`enum`/`functools`/`collections`/`agc.common.failopen`/`agc.guard.tripwire`） | **`modules=31` / `total_self=35.95 ms`**；`agc=['agc', 'agc.guard', 'agc.guard.engine']`；**`heavy=[]`**（其中插件自身导入仅 **`11.0 ms`**） | **PASS**（已彻底消除热路径重型标准库导入） |
| 直接路径 `python -I -B hooks\pre_tool.py` | `min=93.5 ms / p50=151.7 ms / p95=234.8 ms / max=266.5 ms`（CI ≤400 ms PASS；`[WARN > local target 150ms]`） | **`min=73.6 ms / p50=98.1 ms / p95=148.7 ms / max=150.6 ms`**（低于本机 `150 ms` 软目标与 CI `400.0 ms` 硬预算） | **PASS**（本机 150 ms 软目标与 CI 400.0 ms 硬预算双通过） |
| 包装路径 `cmd /s /c ""python" -I -B hooks\pre_tool.py"` | `min=176.2 ms / p50=220.1 ms / p95=318.1 ms / max=347.3 ms`（CI ≤400 ms PASS；`[WARN > local target 180ms]`） | **`min=211.1 ms / p50=263.5 ms / p95=331.2 ms / max=554.9 ms`**（CI ≤400.0 ms PASS；如实注明 `[WARN > local target 180ms]`，另记录本机空 `cmd /s /c exit 0` 约 `167 ms` vs `cmd /d /s /c exit 0` 约 `84 ms` 的宿主 AutoRun 固定开销） | **PASS**（CI 400.0 ms 硬预算 PASS；本机 180 ms 软目标 `[WARN]`） |

#### 同机同会话 Native Host G9 A/B 对比（`git archive c2a9c37` vs `afdd189`，紧邻串行实测）

| 指标 | 修复前基线 `c2a9c37` | 第六轮基线 `afdd189` | 变化幅度 / 备注 |
|---|---|---|---|
| `importtime` 模块数与自耗时 | `56` 模块 / `88.62 ms`（`heavy=['collections', 'enum', 'functools', 'json', 're']`，含 `agc.common.failopen`） | **`31` 模块 / `47.59 ms`**（`heavy=[]`） | 模块数 **`-44.6%`**，导入耗时 **`-46.3%`**（热路径重型标准库清零） |
| 直接路径 `python -I -B`（n=30） | `p50=196.9 ms / p95=341.1 ms` | **`p50=108.1 ms / p95=165.7 ms`** | p50 **`-45.1%`**，p95 **`-51.4%`**（空载独立复测进一步稳定至 `p50=98.1 / p95=148.7 ms`） |
| 包装路径 `cmd /s /c`（n=30） | `p50=369.5 ms / p95=872.6 ms` | **`p50=313.8 ms / p95=589.1 ms`** | p50 **`-15.1%`**，p95 **`-32.5%`**（空载独立复测 `afdd189` 稳定至 `p50=263.5 / p95=331.2 ms` PASS） |

> 注：以上 Native Host G9 验收基准与 A/B 对比均在代码基线 `afdd189` 上无 AppContainer 沙箱隔离层独立实测所得（此前沙箱与全量 G2/G5/G6 并发混跑时曾抖动至 `cmd p95=403.2 ms`，进一步印证将 G9 独立于 G2 运行的工程必要性）。全程未修改或放宽 `CI_BUDGET_MS = 400.0` 任何硬预算阈值。

#### G1–G7 与 G9 门禁复验结果

| 门禁 | 复验命令与范围 | 实测结果 | 最终结论 |
|---|---|---|---|
| **G1 语法编译** | `python -B -m compileall -q agc hooks bin tests` | Exit `0`（0 语法错误） | **PASS** |
| **G2 全量单测** | `python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v`（19 文件共 **200 例**，较第五轮 187 例新增 **+13 例**） | Exit `0`：**`Ran 200 tests in 395.604s` / `OK`**（0 failure, 0 error, 0 skipped, 0 `ResourceWarning`, 0 `Exception ignored`；含 `test_rework_r6_regressions.py` **9/9 PASS**、`test_r3_everyday_66_commands_zero_false_positives` **65/66 0B + #53 `A-TRIP` PASS**、`test_manifest.py` 全仓 19 文件继承 `IsolatedTestCase` **PASS**） | **PASS** |
| **G3 清单 JSON** | `plugin.json` & `hooks.json` UTF-8-SIG 解析 | Exit `0`（`manifest ok`） | **PASS** |
| **G4 宿主清单校验** | `& "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate . --strict` | Exit `0`（`skills 0 · agents 0 · rules 0 · hooks 2 · mcpServers 0 · sidecars 0` / `✔ Validation passed`） | **PASS** |
| **G5 PS 7 & 5.1 AST** | `scripts\*.ps1`（4/4 纯 ASCII 脚本） | Exit `0`（`ps7 ok` / `ps5 ok`） | **PASS** |
| **G6 DryRun (PS 7 & 5.1)** | `Register-AgcIdleTask.ps1` & `Unregister-AgcIdleTask.ps1 -DryRun`（4/4） | Exit `0`（4/4 `"dryRun": true`、零系统变更） | **PASS** |
| **G7 生产路径残留扫描（CI 等价）** | 精确正则扫描 `agc/`、`hooks/`、`bin/`、`scripts/`、`plugin.json`、`hooks.json` 全部 37 个生产文件 + `agc/guard/*.py` 顶层禁导 AST 扫描 | Exit `0`（`G7 scanned=37 hits=0: []`；`GUARD_TOP_FORBIDDEN_IMPORTS: []`） | **PASS** |
| **G9 独立冷启动基准** | `python -I -B tests/bench_cold_start.py --importtime`（空载独立运行，CI 硬预算 `400.0 ms` 未放宽，基线 `afdd189`） | Native Host Exit `0`：**`[G9] verdict: PASS`**（direct `p50=98.1 / p95=148.7 ms`、`cmd /s /c` `p50=263.5 / p95=331.2 ms`、`importtime` `31` 模块、`35.95 ms`、`heavy=[]`；沙箱观测亦 PASS：`p95=234.8 / 318.1 ms`） | **PASS** |

**19 个测试文件用例分布（共 200 用例，较第五轮 187 例新增 +13 例；另含独立 G9 脚本 `tests/bench_cold_start.py`）**：
- **W1 护栏（54 例，+1）**：`test_guard_extract.py` (8)、`test_guard_delete.py` (17)、`test_guard_secret.py` (11, +1)、`test_guard_vcs_sql.py` (11)、`test_guard_contract.py` (7；移除重型 30×2 基准并保留轻量 smoke + 增强热路径 0 重模块导入白名单)
- **W2 压缩与脚本（56 例，+3）**：`test_compact_store.py` (16)、`test_compact_flow.py` (7)、`test_compact_channels.py` (14, +2)、`test_compact_stop.py` (3)、`test_lock_state.py` (10, +1)、`test_ps_scripts.py` (6)
- **W3 验证与回归（90 例，+9）**：`test_manifest.py` (5)、`test_failopen_e2e.py` (7)、`test_rework_r1_regressions.py` (16)、`test_rework_r2_regressions.py` (19)、`test_rework_r3_regressions.py` (13)、`test_rework_r4_regressions.py` (11)、`test_rework_r5_regressions.py` (10)、`test_rework_r6_regressions.py` (9, +9)
