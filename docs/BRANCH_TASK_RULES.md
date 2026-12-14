# agy-guard-compact 分支与任务规则（v2）

> 适用于本项目全部 Orca Worker、Antigravity `/swarm` 内部 worker 与人工贡献者。冲突时优先级：安全红线（§6）> 本文件 > `DEVELOPMENT_PLAN.md`。

---

## 1. 工作树、分支与交接

| 项 | 规则 |
|---|---|
| 基线分支 | `main`（只读；任何 Worker 不得在 `main` 上提交、不得改写其历史） |
| 子工作树名称（Orca `--name`） | `agc-<type>-<scope>`，全小写 kebab-case，≤ 32 字符；`<type>` ∈ `feat/fix/refactor/test/docs/chore/review` |
| 分支名 | 与工作树名一致，由 Orca `worktree new-child` 创建；Worker 不自行 `git checkout -b` |
| 本期分支 | 阶段 3 唯一开发分支 `agc-feat-win-port`；阶段 4 修复在同一分支追加提交 |

### 1.1 通用约束
- 一个分支只对应一个工作树与一个开发 Dispatch；不得混入方案范围外改动。
- 禁止在 Orca 子工作树内再建 Git worktree/分支（含 `/swarm` 的 `share`/`branch` 工作区）。
- 禁止 `git rebase`、`git reset --hard`、`git push`、`git commit --amend`、`git stash`、`git clean -f`、`git checkout -- .`。

### 1.2 角色权限
| 角色 | 工作树 | 写权限 |
|---|---|---|
| 审核员（阶段 2、阶段 4 复审） | `current` 或开发子工作树 | **代码只读**；不得写仓库、不得提交。允许 §6.8 所列临时测试目录与 Python/PowerShell 正常运行产生的缓存（`-B` 运行以减少 pyc） |
| 开发者（阶段 3，Antigravity 协调者 + swarm） | `agc-feat-win-port` | 白名单路径（§2）+ 临时测试目录 |
| 验收官（阶段 4，Codex） | `agc-feat-win-port` | 代码只读；可运行全部门禁（会产生临时目录与缓存，运行后清理 §6.8 目录）；以**提交 SHA** 记录证据 |

### 1.3 方案文档交接（解决“子工作树不含未跟踪文档”）
- 审定版文档位于主工作树 `D:\Projects\agy-guard-compact\docs\`（未跟踪）。总控在派发阶段 3 时，在任务说明中给出两份文件的 **SHA256**。
- 开发协调者的**第一步**：把两份文件从主工作树复制到子工作树 `docs/`，计算 SHA256 与任务说明比对；一致后单独提交 `docs: add approved development plan and branch rules (v2)`。不一致 → 停止并 `ask` 总控。
- 之后对 `docs/DEVELOPMENT_PLAN.md`、`docs/BRANCH_TASK_RULES.md` 的任何修改都必须先经总控批准。

## 2. 分支职责边界（`agc-feat-win-port`）

允许新增/修改（白名单）：

```text
plugin.json  hooks.json  README.md  LICENSE  .gitignore  .github/workflows/ci.yml
hooks/**  agc/**  bin/agc-idle-scan.py  scripts/*.ps1  tests/**  docs/**
```

必须删除：`bin/agy-hook`、`bin/agy-idle-compact`、`bin/t3-antigravity-idle-compact`、`bin/t3-antigravity-sync-instances`、`examples/**`、`install.sh`、`launchd/**`、`systemd/**`、`PROMPT.md`、`tests/test_kit.py`。

白名单外改动 → 先通过 Orca `ask` 申请。

## 3. `/swarm` 内部文件分片

所有内部 worker 用默认 `workspace: "inherit"`，靠**互斥文件所有权**防冲突；不得写他人文件，需要改动时在看板留言给所有者。

| 角色 | 独占可写 |
|---|---|
| **协调者**（Antigravity 主会话） | 全部删除操作（含 `tests/test_kit.py`）、`plugin.json`、`hooks.json`、`agc/__init__.py`、`agc/common/**`、`hooks/pre_tool.py`、`hooks/stop.py`、`README.md`、`LICENSE`、`.gitignore`、`.github/workflows/ci.yml`、`docs/DEVELOPMENT_PLAN.md`、`docs/BRANCH_TASK_RULES.md`、`tests/__init__.py`、`tests/_helpers.py` |
| **W1 护栏开发员** | `agc/guard/**`、`tests/test_guard_*.py` |
| **W2 压缩与计划任务开发员** | `agc/compact/**`（含 `agc/compact/admin.py`）、`bin/agc-idle-scan.py`、`scripts/*.ps1`、`tests/test_compact_*.py`、`tests/test_lock_state.py`、`tests/test_ps_scripts.py` |
| **W3 verifier** | `tests/test_manifest.py`、`tests/test_failopen_e2e.py`、`docs/VERIFICATION_REPORT.md`（协调者不得写此三文件） |

冻结接口（协调者在拉起 W1/W2 **之前**完成并在看板广播签名）：
- `agc.common.env`：`gemini_dir()`、`state_dir()`、`int_env(name, default)`、`is_test_mode()`、`assert_not_real_root(path)`。
- `agc.common.failopen`：`emit_pretool_passthrough()`（无输出）、`emit_pretool_decision(decision, rule_id, index, note)`、`emit_stop_noop()`（`{}`）。
- `agc.common.winpath`：`expand_vars(s, env)`、`normalize(p)`、`is_within(child, root)`（按组件）、`components(p)`。
- `agc.common.log`：`get_logger()`（懒加载）。
- 入口签名：`agc.guard.engine.main(stdin_text: str, environ: dict) -> str | None`（返回 None = 不输出）；`agc.compact.stop_hook.main(stdin_text, environ) -> str`；`agc.compact.worker.main(argv) -> int`；`agc.compact.scan.main(argv) -> int`。
- `tests/_helpers.py`：`IsolatedTestCase`（§5.1 of plan）、`run_hook(script, payload, cwd)`。

顺序：协调者完成删除与冻结接口 → 并行拉起 W1、W2 → 两者看板 `[done]` 后拉起 W3 → W3 报告缺陷 → 由所有者修复 → W3 复验 → 协调者整合、提交、清理（`kill`）全部内部 worker → `worker_done`。

## 4. Commit 规范

- 只有**协调者**执行 `git add`/`git commit`（内部 worker 不得触碰 git 索引）。
- Conventional Commits：`<type>(<scope>): <summary>`（英文祈使句，≤ 72 字符），正文可中文。建议提交序列：
  1. `docs: add approved development plan and branch rules (v2)`
  2. `chore(cleanup): remove T3, launchd, systemd, installer and legacy hooks`
  3. `feat(common): add fail-open, env, path helpers and test isolation`
  4. `feat(guard): add Windows-aware PreToolUse guardrail`
  5. `feat(compact): add gated ACP compaction with Stop hook and idle scan`
  6. `feat(task): add scheduled task scripts`
  7. `test: add manifest and fail-open end-to-end suites`
  8. `docs: rewrite README for Windows plugin`；`ci: switch to windows-latest`
- 每个提交须通过 `python -m compileall -q agc hooks bin`；最后一个提交须通过 §5 全部门禁。
- 提交信息末尾追加执行 Agent 的 `Co-Authored-By:` 行。
- 禁止提交：`__pycache__/`、`*.pyc`、`.pytest_cache/`、`*.log`、`state.json`、真实 `~/.gemini` 数据副本、凭据。

## 5. 必跑门禁（交卷与验收都必须执行并逐条报告退出码）

在仓库根目录，用 **PowerShell 7** 执行（每条单独运行并检查 `$LASTEXITCODE`）：

```powershell
# G1 语法
python -B -m compileall -q agc hooks bin; if ($LASTEXITCODE) { throw 'G1' }

# G2 全量单测
python -B -W error::ResourceWarning -m unittest discover -s tests -t . -v; if ($LASTEXITCODE) { throw 'G2' }

# G3 清单
python -B -c 'import json;[json.load(open(f,encoding="utf-8-sig")) for f in ("plugin.json","hooks.json")];print("manifest ok")'; if ($LASTEXITCODE) { throw 'G3' }

# G4 宿主清单校验（只读；如该命令会写任何文件，改为记录“跳过+原因”）
& "$env:LOCALAPPDATA\agy\bin\agy.exe" plugin validate . --strict; "G4 exit $LASTEXITCODE"

# G5 PowerShell 语法（7 与 5.1）——注意外层单引号
$ps = @(Get-ChildItem scripts\*.ps1); if ($ps.Count -lt 4) { throw 'G5 missing scripts' }
pwsh -NoProfile -Command 'foreach($f in Get-ChildItem scripts\*.ps1){$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$e);if($e){throw $f.Name}};"ps7 ok"'; if ($LASTEXITCODE) { throw 'G5a' }
powershell -NoProfile -Command 'foreach($f in Get-ChildItem scripts\*.ps1){$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$e);if($e){throw $f.Name}};"ps5 ok"'; if ($LASTEXITCODE) { throw 'G5b' }

# G6 DryRun（7 与 5.1，零系统变更）
foreach ($sh in 'pwsh','powershell') { foreach ($s in 'Register-AgcIdleTask','Unregister-AgcIdleTask') { & $sh -NoProfile -File "scripts\$s.ps1" -DryRun; if ($LASTEXITCODE) { throw "G6 $sh $s" } } }

# G7 残留扫描（仅生产路径；exit 1 = 无命中 = 通过；0 = 有命中 = 失败；其他 = 错误）
git grep -nE 'fcntl|systemd|launchd|caveman|session-start|t3 thread|/usr/bin|\.local/bin|immutable=1' -- agc hooks bin scripts plugin.json hooks.json
if ($LASTEXITCODE -eq 0) { throw 'G7 hit' } elseif ($LASTEXITCODE -ne 1) { throw 'G7 error' }

# G8 范围检查
git diff --name-status main...HEAD
```

任一门禁失败：可以并且**必须**如实调用一次 `worker_done` 报告失败（列出失败项与原因），交由总控裁决；不得为通过门禁而删减测试或放宽断言。

## 6. 安全红线（违反即验收不通过）

1. **禁止写入宿主真实目录**：`%USERPROFILE%\.gemini\**`、`%USERPROFILE%\.claude\**`、`%USERPROFILE%\.codex\**`、真实 `%LOCALAPPDATA%\agy-guard-compact`。只允许只读探测（列目录、读非凭据文件、SQLite `?mode=ro`，**禁止 `immutable=1` 打开活跃库**）。
2. **禁止读取凭据**：`oauth_creds.json`、`*.credentials.json`、`*oauth*token*`、私钥、`daemon\hub_*.json` 中的 `csrfToken` 值。
3. **禁止对真实会话产生副作用**：不得运行 `agy acp`、`agy -p`、`agy conversations compact|clean`、`language_server.exe agentapi send-message|new-conversation`；不得伪造 `ANTIGRAVITY_SOURCE_METADATA`；只允许 `--help`、`--version`、`plugin validate`。
4. **禁止修改系统状态**：不得真实注册/删除计划任务（只允许 `-DryRun`/`-WhatIf`/模拟接口）、不得改注册表或持久环境变量。
5. **禁止推送与安装**：不得 `git push`、不得复制/链接插件到 `~/.gemini/config/plugins`。
6. **测试隔离**：测试必须继承 `IsolatedTestCase`；不得删除或绕过运行期真实根断言；`PATH` 上的真实 `agy.exe` 不得被测试调用（缺桩即失败）。
7. 不得删除或修改工作树外文件（§6.8 除外）；不得终止非自己启动的进程。
8. **允许的临时写入**：系统 `%TEMP%` 下由 `tempfile` 创建的目录，及 `D:\agc-test-tmp\<dispatch-id>\`；用完清理。

## 7. 交卷格式（`worker_done` 正文必含）

1. 分支名、`HEAD` SHA、`git log --oneline main..HEAD`。
2. `git diff --stat main...HEAD`。
3. §5 G1–G8 每项：命令、退出码、关键输出行。
4. `DEVELOPMENT_PLAN.md` §6 验收标准逐条：完成/部分/未完成 + 证据（测试名或文件:行）。
5. 冷启动性能统计（p50/p95，采样次数）。
6. 只读能力探测结果，以及仍需人工核验的 M1–M4。
7. 偏离方案之处与理由；已知问题。
8. Swarm 记录：各内部 worker 结论、是否已 `kill`。
