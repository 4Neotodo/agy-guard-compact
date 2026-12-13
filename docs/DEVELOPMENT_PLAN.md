# agy-guard-compact 开发方案（v2.1，已合并阶段 2 双盲会审及 Codex 闭环复核）

> 状态：v2.1（定稿），合并 Codex（A：6 Blocker / 7 Major）与 Antigravity /swarm（B：8 Blocker / 13 Major）评审意见；**Codex 与 Antigravity 闭环复核均 PASS**，并吸收 B 的 4 条非阻断实现提示。
> 基线：`main@c4b75f6`（Fork 自 `vittoriocompagno/antigravity-kit`）。
> 目标宿主：Windows 11 + Antigravity 桌面端 2.0（LS 2.40.0）/ `agy` CLI 1.5.30，Python 3.13（`C:\Python313`），PowerShell 5.1 + 7.6，非管理员用户。
> 编号约定：`A-Bn`/`A-Mn` = Codex 意见，`B-Bn`/`B-Mn` = Antigravity 意见。

---

## 0. 实地事实（v2 修订后）

| # | 事实 | 来源 | 对方案的影响 |
|---|---|---|---|
| F1 | hook 以 `cmd /s /c` 执行，cwd = 插件根，注入 `PLUGIN_ROOT`/`PLUGIN_DATA`；matcher 为 Go RE2 全串匹配，原生支持 `\|` | hooks.md + LS 二进制（B） | 单组正则 matcher（§2.2） |
| F2 | `"decision":"allow"` = 自动放行（绕过宿主审批）。**`{}` 在桌面端 LS 2.40 经 protojson 解为 `Decision=""`、`AllowTool=false` → 被赋为 `deny`**；CLI 1.5.30 对 `{}` 记录 `unrecognized decision ""` 错误。**0 字节 stdout + 退出码 0** 两端均走 `len==0 → nil` 干净放行 | LS/agy 二进制静态分析（B-B1），hooks.md（A-M1） | PreToolUse 非命中与异常兜底一律**空输出**；禁止 `{}`、`allow`；列入人工核验 M2 实机确认 |
| F3 | Stop 负载含 `terminationReason/fullyIdle/continuationActive/transcriptPath/conversationId/lastUserInput/parentConversationId/rootConversationId`，**不含** appDataDir；仅认 `decision:"continue"` | hooks.md + proto（B） | Stop 输出 `{}`（无 decision 即允许停止）；用 `parentConversationId` 零 I/O 跳过子代理 |
| F4 | 工具名：原生 `run_command`（`CommandLine`/`Cwd`）；急加载 MCP `mcp_<server>_<tool>`，agy-fast 为 `mcp_agy-fast_fast_run_checks` / `..._apply_edits`；惰性 `call_mcp_tool` 的 `ServerName = "agy-fast_fast"`；可能存在 `mcp_tool` 步骤名 | LS 二进制、agy-fast `rules/AGENTS.md`、`mcp_config.json`（B-B3） | matcher：`run_command\|call_mcp_tool\|mcp_tool\|mcp_.*_(run_checks\|apply_edits)` |
| F5 | agy-fast `run_checks.commands` 运行时接受：数组 / **JSON 数组字符串**；元素为 **字符串** 或 `{command,cwd,...}`；`apply_edits.verify` 为字符串或 `{command,cwd}`；`cwd` 可缺省，此时用 MCP `roots/list` 根；agy-fast 还有 `node mcp-server.mjs --cli check\|checks\|run_checks` CLI 形态 | `mcp-server.mjs` L4560-4619、L10559-10659、L11200-11224、L13414-13525（A-B4、B-B3） | 有界递归规范化提取（§2.3） |
| F6 | `config.json` → `plugins.<目录名>.enabled`；无条目回落 `plugin.json` 的 `"disabled"`；Windows 下 `config.json` 可能带 BOM | plugins.md、agy changelog 1.2.16（B-M13） | `utf-8-sig` 读取；缺条目与坏类型区分（§3.7） |
| F7 | 存储目录：`antigravity`（桌面，主力：345 行，64 顶层/281 子会话）、`antigravity-cli`（65 行）、`antigravity-ide`（本机无）；桌面库 `journal_mode=wal` | 只读查询（A、B） | 只读 `mode=ro`，禁 `immutable=1`（§3.3） |
| F8 | **（v1 误诊已更正）** CLI 库 65 行中 63 行 `status=''` 且 `app_data_dir='antigravity'`，ID 全部也在桌面库、transcript 只在桌面目录 → 是**桌面会话的镜像索引行**；仅 2 行真属 CLI（`app_data_dir='antigravity-cli'`、`status=IDLE`）。**会话归属以 `app_data_dir` 列为准** | 只读交叉统计（A-B1、B-B4，总控复核属实） | 候选只取 `app_data_dir == 所在目录名`；跨库按 cid 去重；`agy acp` 对他端会话返回 `-32002` |
| F9 | Windows `workspace_uris`：`file:///d%3A/...`、`file:///C:/...`、空串；Python 3.13 先 `unquote` 再 `url2pathname` 会双重解码（`%2520`→空格），只传 path 会丢 UNC 主机 | 只读实测（A-M3） | 自写解析：拆 authority、只解码一次（§3.4） |
| F10 | `last_modified_time` 7 位小数 + `+00:00` | 只读查询 | 截断到 6 位 |
| F11 | transcript：345 个中 154 个 > 256 KiB，最大 3.21 MiB；279 个的尾部 256 KiB 中没有 `USER_INPUT`；单文件可有多达 18 个历史 `CHECKPOINT` | 只读统计（B-M8/M9、m3） | 阶梯尾读 + 以 step_index 判定新增（§3.3/§3.5） |
| F12 | `agy.exe` 在 `%LOCALAPPDATA%\agy\bin\`；`agy acp --stdio --gemini-dir --app-data-dir`（`--app-data-dir` 只接受名称，拒绝绝对路径）；支持 `agy plugin validate <dir> --strict` | `--help`、二进制（B-M6/M7） | 发现顺序 `AGC_AGY_BIN`→PATH→`%LOCALAPPDATA%\agy\bin\agy.exe`；门禁加 validate |
| F13 | `agy conversations compact` = 磁盘瘦身（保留备份），非上下文 CHECKPOINT | `--help`（A、B 一致） | **禁止使用** |
| F14 | `language_server.exe agentapi send-message --as-user` **仅限 sidecar**（校验 `ANTIGRAVITY_SOURCE_METADATA`，否则报错 “--as-user can only be used by a sidecar”）；LS 内无 CLI 斜杠展开包 | LS 帮助 + 二进制（B-B5） | **agentapi 通道从方案中移除**（不得伪造 sidecar 元数据） |
| F15 | `python` → `C:\Python313\python.exe`（先于 WindowsApps 存根）；`python -I` 冷启动经 `cmd /c` p50≈101 ms / p95≈129 ms；顶层导入 `pathlib+urllib` 使 p95≈210 ms，`logging.handlers` p95≈141 ms | 实测（B-M5） | 护栏热路径禁止这些顶层导入 |
| F16 | 现有单测 Windows 下 9 中 4 报错 | 实测 | 全部重写，删除 `tests/test_kit.py` |
| F17 | `CREATE_NO_WINDOW` 与 `DETACHED_PROCESS` 同用时前者被忽略；脱离控制台进程启动控制台程序会新开窗口；在 `KILL_ON_JOB_CLOSE` 且不允许 breakaway 的作业里，去掉 breakaway 重试后孙进程会随父作业关闭被杀 | MS 文档 + 本机作业对象实测（A-M5、B-M10） | 两级启动 + 巡检兜底（§3.6） |
| F18 | `msvcrt.locking` 跨进程竞争抛 `PermissionError(13)`（不是 `BlockingIOError`）；未 `seek(0)` 解锁抛错；`os.replace` 在被占用时抛 WinError 5/32 | 实测（B-M11、A-m1） | §3.8/§3.9 |
| F19 | 非管理员下 Task Scheduler 子文件夹可能 `0x80070005` | 实测 ACL（B-M12） | 任务放根路径 `\`，名称前缀 `agy-guard-compact-` |

---

## 1. 目标与边界

### 1.1 保留并重做
- **模块 A**：PreToolUse 确定性安全护栏（Windows + agy-fast 全覆盖）。
- **模块 B**：双阈值自动 `/compact`：Stop hook（≥400k，回合结束后 3 s 延迟、后台无窗）+ 计划任务闲置巡检（≥150k 且闲置 ≥15 min）。
- **通道定位（v2 如实声明）**：自动触发通道仅 **ACP**（`agy acp`）。CLI 会话可全自动；**桌面端会话能否自动压缩取决于人工核验 M1**（`agy acp --app-data-dir antigravity` 在桌面 LS 运行时能否安全加载并产生 CHECKPOINT）。未核验前桌面端为 `pending_manual`（只记录、不动作）。所有通道出厂均为**未启用**，需用户核验后显式启用（§3.5）。

### 1.2 删除清单
`bin/agy-hook`、`bin/agy-idle-compact`、`bin/t3-antigravity-idle-compact`、`bin/t3-antigravity-sync-instances`、`examples/`（全部）、`install.sh`、`launchd/`、`systemd/`、`PROMPT.md`、`tests/test_kit.py`；CI 中 ubuntu/macos 矩阵与 bash 安装器冒烟。

### 1.3 零占用硬约束
插件目录不得含 `rules/`、`skills/`、`mcp_config.json`；hooks.json 只允许 `PreToolUse` 与 `Stop`；PreToolUse 永不使用 `overwrite`/`permissionOverrides`/`injectSteps`；Stop 永不输出 `decision`。命中护栏时 `reason` 只含**规则 ID + 命令序号 + 固定说明**（不回显命令文本、不回显用户键值），≤ 160 字符。“零缓存扰动”需经 M2 实机确认，不能仅凭清单签署。

### 1.4 非目标
不做输出压缩/会话快照/规则注入；不支持 Linux/macOS；护栏不分析外部脚本文件内容（`.\x.ps1`、`python x.py` 只看命令行本身）；不推送、不自动安装。

---

## 2. 架构

### 2.1 目录结构

```text
agy-guard-compact/
├── plugin.json                  # name=agy-guard-compact
├── hooks.json                   # 仅 PreToolUse + Stop
├── hooks/
│   ├── pre_tool.py              # 薄入口：自身路径定位包 → agc.guard.engine.main()；顶层兜底 → 空输出
│   └── stop.py                  # 薄入口：→ agc.compact.stop_hook.main()；顶层兜底 → "{}"
├── agc/
│   ├── __init__.py              # __version__
│   ├── common/                  # 【接口冻结区，协调者先写】
│   │   ├── env.py               # AGC_* 读取、默认值、gemini_dir/state_dir；测试隔离断言（§5.1）
│   │   ├── failopen.py          # emit_pretool_passthrough()=无输出；emit_pretool_decision(d,rule,idx)；emit_stop_noop()="{}"
│   │   ├── winpath.py           # 纯字符串 Windows 路径正规化（只用 ntpath/os/re，禁止顶层导入 pathlib/urllib）
│   │   └── log.py               # 懒加载轮转日志（仅模块 B 使用；护栏热路径不得导入）
│   ├── guard/
│   │   ├── extract.py           # toolCall → [CommandUnit(text, base_cwd, origin, index)]（§2.3）
│   │   ├── lexer.py             # 三套词法：PowerShell / cmd / POSIX；包装展开；编码命令解码
│   │   ├── paths.py             # 目标解析：基准 cwd、变量展开、关键路径、安全根判定、junction
│   │   ├── rules_delete.py
│   │   ├── rules_secret.py
│   │   ├── rules_vcs_sql.py     # git / SQL / docker / 磁盘
│   │   └── engine.py            # main()：读 stdin → 提取 → 判定 → 最严结果
│   └── compact/
│       ├── uri.py               # file URI → Windows 路径（§3.4）
│       ├── discover.py          # 存储目录、agy.exe 发现
│       ├── store.py             # SQLite 只读、阶梯尾读 transcript、归档判定
│       ├── enabled.py           # 启用判定（§3.7）
│       ├── lock.py              # msvcrt 锁（§3.8）
│       ├── state.py             # state.json（§3.9）
│       ├── channels.py          # ACP 客户端 + 通道生效集合 + 后验校验（§3.5）
│       ├── spawn.py             # 两级脱离启动（§3.6）
│       ├── stop_hook.py         # Stop 判定 + 调度
│       ├── worker.py            # 单会话执行（入口 `python -I -B <root>\agc\compact\worker.py --job <json-file>`）
│       └── scan.py              # 巡检（入口 bin/agc-idle-scan.py）
├── bin/agc-idle-scan.py         # 计划任务入口：自身路径定位包 → agc.compact.scan.main()
├── scripts/
│   ├── Register-AgcIdleTask.ps1
│   ├── Unregister-AgcIdleTask.ps1
│   ├── Get-AgcStatus.ps1        # 严格只读诊断
│   └── Set-AgcChannel.ps1       # 唯一写入通道核验记录的工具（-Enable/-Disable，需 -VerifiedConversation 证据）
├── tests/
├── docs/
├── .github/workflows/ci.yml     # windows-latest，Python 3.12/3.13，pwsh + powershell
├── README.md                    # 重写
└── LICENSE                      # 保留上游 MIT 版权并追加
```

所有入口（hooks、worker、scan）以 `python -I -B` 运行（`-B` 不写 pyc），自行把 `os.path.dirname` 推得的插件根插入 `sys.path[0]`；不依赖 cwd，测试须从无关 cwd 启动验证。

### 2.2 hooks.json

```json
{
  "agy-guard-compact-guard": {
    "PreToolUse": [
      {
        "matcher": "run_command|call_mcp_tool|mcp_tool|mcp_.*_(run_checks|apply_edits)",
        "hooks": [{ "type": "command", "command": "python -I -B hooks\\pre_tool.py", "timeout": 5 }]
      }
    ]
  },
  "agy-guard-compact-compact": {
    "Stop": [{ "type": "command", "command": "python -I -B hooks\\stop.py", "timeout": 5 }]
  }
}
```

- 只读 MCP 工具（`batch_search`/`read_slices`/`quick_outline`）不触发 hook，避免每次 ~100 ms 冷启动。
- `mcp_.*_(run_checks|apply_edits)` 同时覆盖 `mcp_agy-fast_fast_*` 与独立安装名 `mcp_fast_*`；对非 agy-fast 的同名工具，extract 以服务器名白名单判定，不认识即空输出。
- 精确 matcher 需经 M2 用 `AGC_DEBUG_PAYLOAD_LOG` 采集实际名称后确认；采集期允许用户临时改 `"*"`（README 说明），采集只记白名单化的名称、键名、值类型，不记值。

### 2.3 命令提取（`extract.py`）

统一规范化流程，**直接调用与惰性调用共用**，深度 ≤ 4、总命令数 ≤ 64、单条 ≤ 32 KiB：

1. 识别调用：
   - `run_command` → 文本 `args.CommandLine`，基准 cwd `args.Cwd`。
   - `call_mcp_tool` / `mcp_tool` → 取 `ServerName|serverName|server_name`、`ToolName|toolName|tool_name`、`Arguments|arguments|args`；服务器名匹配 `^(agy-fast_fast|agy-fast|fast)$`（大小写不敏感）且工具名为 `run_checks`/`apply_edits` 时继续；`Arguments` 为字符串则 `json.loads`（可多层，按深度上限）。
   - `mcp_*_run_checks` / `mcp_*_apply_edits` → 直接取 `args`（服务器段须匹配上面的白名单）。
2. `run_checks`：`commands` 若为字符串先 `json.loads`；元素为字符串 → 该字符串；为对象 → `command`；子 cwd = `item.cwd` 相对 `args.cwd` 解析。
3. `apply_edits`：`verify` 为字符串或对象（`command`、`cwd`）。
4. **基准 cwd 缺失**：用事件 `cwd`；仍缺失或 `workspacePaths` 多根且无法判定 → 标记 `base_unknown`（相对目标视为“不可解析”，见 §3.1）；**绝不**回落插件目录。
5. 结果分类：
   - 确认不可执行（JSON 损坏、元素为布尔/null/空数组——agy-fast 自身会拒绝执行）→ 忽略该项。
   - **已识别为执行型工具但无法完整检查**（超深度、超数量、类型无法判定但可能执行）→ `force_ask`（规则 `A-UNCHK`）。
6. 每条命令逐条判定，**取最严**（`deny` > `force_ask` > 无），混合数组中任一项命中即生效。
7. 另将 `node ...mcp-server.mjs --cli check|checks|run_checks ...`（agy-fast CLI 形态，出现在 run_command 文本中）在 lexer 中展开：其 JSON/参数中的命令递归判定。

---

## 3. 模块设计

### 3.1 模块 A：护栏规则

**安全根与定位基准严格分离（A-B5、B-B2）**
- **定位基准**（resolve base）：只用于把相对路径变绝对，可来自模型参数 `Cwd/cwd`。
- **授权安全根**（safe roots）：仅来自**宿主可信字段** `workspacePaths[*]`（为空时回落事件 `cwd`），加 `%TEMP%`、`%TMP%`、`%USERPROFILE%\.gemini\antigravity\scratch`、`AGC_EXTRA_SAFE_ROOTS`（`;` 分隔）。**模型提供的 cwd 永不进入安全根。**
- 过宽根剔除：任何安全根若等于或是关键路径的祖先（盘符根、`%USERPROFILE%`、`C:\Users`、`C:\Windows` 等）→ 从安全根中剔除并记日志。
- 判定按**路径组件**比较（`ntpath.normcase` 后逐段），杜绝 `D:\Proj` 与 `D:\Projects2` 同前缀误判。
- 目标解析：变量展开 → 相对基准拼接 → `ntpath.normpath`；对**最近存在的祖先**做 `os.path.realpath` 以识破 junction/符号链接外逃（仅本地盘；UNC `\\server\share` 与映射网络盘**不做** realpath/isdir，直接按“安全根外”处理，避免 hook 内触网）。
- `cd`/`Set-Location`/`pushd` 改变当前目录后，同一命令行中后续相对目标视为**不可解析**。
- 驱动器相对路径（`C:foo`）、设备路径（`\\.\`、`\\?\GLOBALROOT`）、未展开变量、`$(...)`、脚本块、管道输入 → **不可解析**。

**词法（`lexer.py`，A-M2、B-M2）**
- 依据外壳选择词法：`run_command` 在 Windows 上按 PowerShell 处理；`cmd /c`、`cmd.exe /k` 片段按 cmd；`bash/sh/wsl -c` 按 POSIX；agy-fast 命令的实际外壳不固定（可能选 PowerShell，也可能以 `shell:true` 回落到 `cmd.exe`，见 `mcp-server.mjs` L789-823）→ **同时按 PowerShell 与 cmd 两套词法判定，取最严**。
- PowerShell：反引号转义归一化（``Rem`ove-Item`` → `Remove-Item`）；调用运算符 `&`、点源 `.`；模块限定名 `Microsoft.PowerShell.Management\Remove-Item`；别名 `ri/rm/rmdir/rd/del/erase`；参数前缀缩写大小写不敏感（`-r`、`-Rec`、`-fo`）；`-Recurse:$false` 视为非递归；`-WhatIf` 视为干跑放行；参数数组（`-Path a,b`）；splatting（`@p`）→ 不可解析；`--%` 之后按原样 cmd 词法；`$()`、脚本块 `{}`、`Invoke-Expression/iex`、`Start-Process/saps/start` 内的内容递归检查。
- cmd：无空格开关（`rd/s/q`）、`^` 转义、`&`/`&&`/`||` 分段、`erase /s`、`del /s`。
- POSIX：`rm -r/-R/--recursive`、引号与转义。
- 编码命令：`powershell|pwsh` 的 `-EncodedCommand` 及其无歧义前缀（`-e`、`-ec`、`-en`、`-enc`…，排除 `-ExecutionPolicy/-ep/-ex`）→ Base64 → UTF-16LE 递归检查；解码失败 → `force_ask`。
- 嵌套展开上限 4 层；超限且内容含高危关键字 → `force_ask`。
- 内联解释器：`python -c`、`node -e`、`pwsh -c` 中出现 `shutil.rmtree`、`os.remove`、`fs.rmSync`、`rimraf`、`Remove-Item` 等 → 目标可解析则按删除规则，否则 `force_ask`。
- `robocopy <src> <dst> /MIR|/PURGE` 视为对 `<dst>` 的递归删除。

**规则表（规则 ID 用于 reason）**

| 决策 | ID | 规则 |
|---|---|---|
| deny | `D-CRIT` | 递归删除目标命中关键路径：**精确匹配表**（盘符根 `X:\`、`X:\*`、`C:\Users`、`%USERPROFILE%`、`%APPDATA%`、`%LOCALAPPDATA%`、`/`、`~`）与**子树前缀表**（`C:\Windows\**`、`C:\Program Files*\**`、`C:\ProgramData\**`、`%USERPROFILE%\.gemini\**`、`%USERPROFILE%\.ssh\**`、`%USERPROFILE%\.claude\**`、`%USERPROFILE%\.codex\**`）。关键路径优先于安全根。 |
| deny | `D-OUT` | 递归删除（PS `-Recurse` 任意缩写，不要求 `-Force`；cmd `rd/rmdir /s`、`del/erase /s`；POSIX `rm -r`；robocopy `/MIR`/`/PURGE`；内联解释器删除）且可解析目标落在安全根外；含通配符但**静态前缀**已在安全根外（`C:\Data\*`）同样 deny |
| deny | `D-SECRET` | 读取器 × 机密路径，**逐目标独立判定**（`cat .env .env.example` 仍 deny）。读取器：`cat/type/gc/Get-Content/more/less/head/tail/nl/bat/sed/awk/strings/grep/rg/sls/Select-String/findstr/find/Format-Hex/certutil -dump|-encode/Copy-Item … CON`、`[IO.File]::ReadAll*`、`${path}` 变量读取、`Get-Content -Raw`。机密路径：`.env`、`.env.*`（除 `.example/.sample/.template/.schema/.dist`）、`.modal.toml`、`id_rsa*`、`id_ed25519*`、`id_ecdsa*`（除 `.pub`）、`*.ppk`、`*.pem`、`*.key`、`*.pfx`、`*.p12`、`oauth_creds.json`、`*.credentials.json`、`*oauth*token*`、`application_default_credentials.json`、`.git-credentials`、`.netrc`、`_netrc`、`.npmrc`、`.pypirc`、`.aws\credentials`、`.kube\config`、`.docker\config.json`、`%USERPROFILE%\.gemini\antigravity\daemon\hub_*.json`、`.ssh\*`（除 `*.pub`、`known_hosts`、`config`） |
| deny | `D-DISK` | `Format-Volume`、`Clear-Disk`、`Initialize-Disk`、`format X:`、`diskpart` |
| force_ask | `A-UNRES` | 递归删除但目标不可解析（变量、管道、splatting、`base_unknown`、`cd` 后相对路径、超限） |
| force_ask | `A-ROOT` | 递归删除目标为安全根自身或其 `.git` 子树 |
| force_ask | `A-UNCHK` | §2.3 第 5 步“已识别执行但无法检查”；编码命令解码失败 |
| force_ask | `A-PUSHF` | `git [全局参数 -C/-c/--git-dir/--work-tree…] push` 含 `--force`、`-f`、`--force-with-lease`、`--force-if-includes`、`+refspec`、`--mirror`、`--delete`/`-d`/`:branch` |
| force_ask | `A-PUSHM` | push 目标 refspec 的**目的端**精确为 `main`/`master`（`main`、`HEAD:main`、`refs/heads/master`、`x:main`）；`feat/main-fix` 不命中 |
| force_ask | `A-GITD` | `git reset --hard`、`git clean` 含 `-f`/`--force`（`-fd`、`-xdf`）、`git checkout -- .`/`git restore .`（工作区整体丢弃） |
| force_ask | `A-SQL` | `DROP (DATABASE\|SCHEMA\|TABLE)`、`TRUNCATE [TABLE]`，仅当出现在**数据库执行上下文**：`psql/mysql/sqlite3/sqlcmd/duckdb/mongosh/clickhouse/Invoke-Sqlcmd` 的命令行参数或 `-c/-e/-Q/--execute` 值中；`git commit -m`、`echo`、`rg`、`grep` 的文本不命中 |
| force_ask | `A-DOCK` | `docker [全局参数] system prune`、`volume prune|rm`、`compose down -v|--volumes` |
| 空输出 | — | 其他所有情况（含安全根子目录内、不含 `..` 的普通递归删除与清理通配符，如 `.\dist\*`） |

**输出**：命中 → `{"decision":"deny"|"force_ask","reason":"[agy-guard-compact] <ID> cmd#<n>: <固定说明>"}`；非命中 / 任何异常 / `AGC_DISABLE_GUARD=1` → **0 字节输出**，退出码 0。

**性能**：热路径只允许导入 `sys/os/json/re/ntpath/base64`；禁止 `pathlib`、`urllib`、`logging`、`sqlite3`、`subprocess`、`shlex`（自写词法）。预算：直接 `python -I -B` 冷启动 30 次，本机 p95 ≤ 150 ms、经 `cmd /c` p95 ≤ 180 ms；CI 阈值 p95 ≤ 400 ms（仅告警不判失败的阈值另记）。

### 3.2 模块 B：流程

```text
Stop hook（目标 < 300 ms，无 SQLite 等待）
  parentConversationId 非空 → {}
  terminationReason != NO_TOOL_CALL or !fullyIdle or continuationActive → {}
  lastUserInput 精确为 "/compact"（不含带参数形式）→ {}
  阶梯尾读 transcript → tokens < AGC_IMMEDIATE_TOKENS → {}
  生成 job 快照 {cid, storeRoot, appDir, transcriptPath, lastStepIndex, fileSize, stopTs, tokens, pluginRoot}
  写入 state_dir\jobs\<cid>-<ts>.json → spawn worker → {}
worker（sleep AGC_STOP_DELAY_SEC=3）→ 执行协议（§3.3 复核 → §3.5 发送 → 后验）
计划任务 scan（每 5 min）
  全局锁 → 启用判定 → 遍历存储目录 → 候选：
    (a) tokens ≥ AGC_IDLE_TOKENS 且闲置 ∈ [AGC_IDLE_MIN_SEC, AGC_IDLE_MAX_SEC]
    (b) 兜底（仅接管 Stop job）：state_dir\jobs\ 中存在与候选 appDir、cid、lastStepIndex 完全匹配、
        创建 ≤ AGC_JOB_TTL_SEC（默认 600）且未被消费的 Stop job，并且闲置 ≥ 30 s；
        没有合格 job 的会话（取消、异常结束、未触发 Stop 的会话）一律只走 (a) 的 15 分钟闲置分支
  每个候选在发送前于锁内单独复核（不使用批首快照）；兜底分支额外复核无续聊（无 step_index > job.lastStepIndex 的 USER_INPUT）且 tokens 仍 ≥ 阈值
  job 生命周期：worker 或 scan 取用时在锁内原子改名为 *.consumed；过期 job 由 scan 清理
```

### 3.3 候选、复核与归属（A-B1/B3、B-B4/B6/B7、M9）

- **SQLite**：`sqlite3.connect(Path(db).as_uri() + "?mode=ro", uri=True, timeout=0.2)`（Stop 路径不开库；scan/worker 可用 `timeout=2`）。**禁止 `immutable=1`**；忙/锁/损坏 → 跳过本轮。方案不承诺“零触碰旁文件”（WAL 模式下 SQLite 自行管理 `-shm`），但绝不写入主库。
- **归属**：`WHERE parent_conversation_id='' AND nesting_depth=0 AND killed=0 AND not_fully_idle=0 AND app_data_dir = :dir_name`（`:dir_name` = 所在存储目录名）。`app_data_dir` 为空或与目录名不符 → 视为镜像/未知归属 → 跳过。跨库同 cid → 以归属库为准，其余忽略。状态须为 `CASCADE_RUN_STATUS_IDLE`（v1 的“接受 `''`”撤销）。
- **transcript 尾读**：先读尾部 256 KiB，若缺完整最后一行、缺 `PLANNER_RESPONSE` 或缺 `USER_INPUT` → 扩到 1 MiB → 4 MiB；仍缺 → 跳过。丢弃首个不完整行；尾行不完整（无换行结尾且 JSON 失败）→ 视为正在写入 → 跳过。
- **可压缩条件**：最后一条有意义步骤（`USER_INPUT/PLANNER_RESPONSE/CHECKPOINT`）为 `PLANNER_RESPONSE` 且 `status == "DONE"`；最后一条 `USER_INPUT` 去 `<USER_REQUEST>` 包裹后 ≠ `/compact`（**`/compact <msg>` 不视为已压缩**，它会继续执行）；tokens = 该 `PLANNER_RESPONSE.input_tokens + cache_read_tokens`。
- **归档**：`annotations/<cid>.pbtxt` 以 `(?m)^\s*archived\s*:\s*true\b` 判定；读取失败 → 跳过。
- **发送前复核（每个候选、每次发送前）**：重新检查启用状态 → 重新读 SQLite 行（归属、IDLE、`now - last_modified_time ≥ 2 s`）→ 重读 transcript：Stop 任务要求无 `step_index > job.lastStepIndex` 的 `USER_INPUT`，且末条有意义步骤仍满足可压缩条件。不使用 SQLite `step_count` 与 Stop 快照比对（LS 延迟落库会导致误放弃）。
- **工作区 cwd**：由 §3.4 解析；不可信/不存在 → 不发送（记录 `skip_cwd`），不回落 HOME。

### 3.4 URI 解析（`uri.py`）

`urlsplit`：scheme 必须为 `file`；`netloc` 非空且非 `localhost` → UNC `\\netloc\path`；path 只 `unquote` **一次**（自写，不调用 `url2pathname`）；去掉前导 `/` 后若匹配 `^[A-Za-z]:` 则为盘符路径（盘符大写）；`/` → `\`；`ntpath.normpath`。空串、非 JSON、非 list、非 file → 无效。测试覆盖 `file:///d%3A/a`、`file:///C:/a%20b`、`file:///C:/foo%2520bar`（→ `foo%20bar`）、`file://server/share/x`、中文路径。

### 3.5 通道、门控与后验（A-B2/B3、B-B5、M8）

**唯一实现通道：ACP**：`agy.exe acp --stdio --gemini-dir <g> --app-data-dir <dir_name>`，`initialize` → `session/load{sessionId,cwd,mcpServers:[]}` → `session/prompt "/compact"`。
- 客户端实现：单调时钟全程期限 `AGC_COMPACT_TIMEOUT_SEC`（默认 240）；stdout/stderr **双线程排空**；UTF-8；区分 `id` 响应、通知与**服务端发起的请求**（如 `session/request_permission`）→ 一律拒绝（回 error/cancelled），绝不自动授权；超时仅终止自己启动的进程树。
- 子进程 `creationflags=CREATE_NO_WINDOW`。
- 自定义存储（`transcriptPath` 不在 `<gemini>\<名称>\brain\...` 下，如 Orca 的 `agy-sessions\<hash>`）→ 通道 `none`。

**生效集合 = 显式启用 ∩ 有效核验记录**：
- `state_dir\channels.json` 记录：`{channel:"acp", appDir, agyVersion, lsVersion(若桌面), host, verifiedAt, verifiedConversation, enabled:true}`；由 `scripts\Set-AgcChannel.ps1 -Enable -AppDir antigravity-cli -VerifiedConversation <cid>` 写入（脚本校验该 cid 的 transcript 中确有 M1 产生的新 CHECKPOINT 后才写）。
- `agy --version` 或桌面 LS 版本与记录不符 → 记录失效（升级失效），回到 `pending_manual`。
- 出厂无记录 → 所有存储均 `pending_manual`：只写 state 与日志，`Get-AgcStatus.ps1` 展示“有 N 个会话达到阈值但通道未核验”。
- 不做自动跨通道/跨端回退。

**发送事务（防重复，“最多一次”，v2.1 按 A 闭环复核 B3 重写）**：
1. 持全局锁；复核（§3.3）。
2. 原子持久化 `in_flight = {cid, appDir, channel, baselineLastStepIndex, baselineFileSize, phase:"pre_prompt", startedAt}`；持久化失败 → 禁止发送。
3. 执行 ACP：`initialize` → `session/load`。**在把 `session/prompt` 写入 stdin 之前**，先原子更新 `in_flight.phase = "prompt_sent"`（更新失败 → 不发 prompt，按第 6 条处理）。
4. **成功判定看基线后的全部增量**：在 `AGC_VERIFY_TIMEOUT_SEC` 内轮询 transcript，取所有 `step_index > baselineLastStepIndex` 的步骤，当且仅当：
   - 增量中存在结构化 `CHECKPOINT` 步骤；且
   - 增量中每一步的类型都在 M1 核验时记录的 `expectedDeltaTypes` 白名单内（默认仅 `USER_INPUT`（内容为 `/compact`）、`CHECKPOINT`；M1 观测到的系统步骤可由 `Set-AgcChannel.ps1` 写入白名单）；**任何 `PLANNER_RESPONSE`、工具调用/工具结果步骤，无论出现在 CHECKPOINT 之前还是之后，都不算成功**。
   判定时机：等 `session/prompt` RPC 返回后，再经短稳定窗口（`AGC_VERIFY_STABLE_SEC`，默认 5 s，期间增量无变化）才判定；窗口内出现新的非白名单步骤即按第 5 条处理；不得首次见到 CHECKPOINT 即判成功，也不在已稳定后空等到期限。
   满足 → `status=ok`，清 `in_flight`。
5. **“可能已发送”的失败**（`phase == "prompt_sent"` 之后发生的任何非成功：EOF、断流、RPC 错误、超时、增量含非白名单步骤、transcript 轮转/截断/无法归因）→ 把记录转为 `status=unresolved` 永久保留（不随裁剪删除），**立即停用该通道**，等待用户复核；不自动重试、不换通道、不清零。
6. **“可证明未发送”的失败**（`phase == "pre_prompt"` 时失败：进程启动失败、`initialize`/`session/load` 返回错误或 EOF、prompt 前的状态写入失败）→ 清 `in_flight`，计入 `consecutiveErrors`，可在冷却后重试；连续 ≥3 次停用通道。
7. 启动时发现遗留 `in_flight`：`phase=="pre_prompt"` → 按第 6 条处理；`phase=="prompt_sent"` → 按第 5 条转 `unresolved` 并停用通道。state 损坏 → 停用全部通道，等待用户复核。
8. 去重：`ok` 与 `unresolved` 的 `(appDir,cid,lastStepIndex)` 永不重发；`pending_manual` 不计为尝试；同会话两次发送间隔 ≥ `AGC_COOLDOWN_SEC`。
9. `Set-AgcChannel.ps1` 的 M1 流程：先记录目标一次性会话的基线 `lastStepIndex`，用户手动执行 M1 后再读取增量，确认含新 CHECKPOINT 且无模型回复/工具步骤，才写入 `channels.json`（含 `expectedDeltaTypes`）；复核恢复 `unresolved` 也走此脚本（`-Resolve <cid>`）。该脚本写 `channels.json`/`state.json` 时必须通过 Python 辅助入口（`python -I -B -m agc.compact.admin ...`，由 W2 实现）复用 `lock.py` 与 `state.py` 的锁与原子写协议，不在 PowerShell 中直接改写 JSON。

### 3.6 后台无窗启动（`spawn.py`）

1. Stop hook → `pythonw.exe -I -B worker.py --job <file>`，`creationflags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB`，`close_fds=True`，三路 `DEVNULL`，cwd=插件根。
2. 若因作业对象禁止 breakaway 抛 `OSError` → 去掉 `CREATE_BREAKAWAY_FROM_JOB` 重试一次并记 warn（可能随宿主作业被杀；由 §3.2(b) 巡检兜底）。
3. `pythonw.exe` 不存在 → 回落 `python.exe`，此时只用 `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`（不混用 `DETACHED_PROCESS`）。
4. worker 启动 `agy.exe` 用 `CREATE_NO_WINDOW`。
5. 不承诺 worker 一定存活；测试覆盖：父进程正常退出后 worker 存活、禁止 breakaway 的作业中降级路径、假子程序无窗（`STARTUPINFO` 检查）、巡检兜底。

### 3.7 启用判定（`enabled.py`）

用于 scan 与 worker 发送前：
1. `config_gemini_dir` 固定为 `AGC_GEMINI_DIR` → `%USERPROFILE%\.gemini`（与存储根解耦，B-M7）。
2. 插件目录：worker 优先用宿主传入的 `PLUGIN_ROOT`（由 Stop hook 写入 job），scan 用自身所在根；目录名 = `AGC_PLUGIN_DIR_NAME` → 插件根目录名。插件根不在 `<config_gemini_dir>\config\plugins\` 下（开发副本/旧副本）→ 跳过（防旧计划任务调用旧副本）。比较使用逻辑规范路径（`ntpath.abspath` + `normpath` + `normcase`），**不用 `realpath`**，以兼容以目录 junction 链接安装（M4）。
3. `config.json`（`utf-8-sig`）：`plugins[<目录名>]` 存在 → 其 `enabled` 为 `false` 时禁用；键缺失视为启用；`enabled` 非布尔 → 跳过本轮。
4. 无条目 → 读 `plugin.json`（大小写不敏感查找 `plugin.json`/`Plugin.json`）的 `disabled`。
5. 插件目录缺失 / config 不可读 / JSON 非法 → 跳过本轮并记日志。
6. 总开关 `AGC_DISABLE_COMPACT=1`。

### 3.8 文件锁（`lock.py`）

`fd = os.open(lock, O_RDWR|O_CREAT|O_BINARY)`；`os.lseek(fd,0,0)`；`msvcrt.locking(fd, LK_NBLCK, 1)`；竞争抛 `OSError`（`errno` ∈ EACCES/EAGAIN/EDEADLK）→ 返回“未获锁”；其他 `OSError` → 记日志并视为未获锁。释放：仅在获锁成功后 `lseek(fd,0,0)` → `LK_UNLCK`，最终 `os.close`。测试：两进程互斥、持有者异常退出后可重获。

### 3.9 状态与日志

- `state_dir` = `AGC_STATE_DIR` → `%LOCALAPPDATA%\agy-guard-compact`；子目录 `jobs\`、`logs\`。
- `state.json`：`{version:2, compacted:{"<appDir>:<cid>":{lastStepIndex,attemptedAt,tokensBefore,channel,status,detail}}, inFlight:{...}|null, channelHealth:{acp:{consecutiveErrors,disabled,reason}}}`；条目 ≤200 条（裁剪时保留 `inFlight`、`unresolved` 记录与通道停用记录）。
- 写入：唯一临时文件（`state.json.<pid>.<rand>.tmp`）→ `os.replace`，遇 WinError 5/32 退避重试 ≤5 次 × 200 ms；读取损坏 → 视为事故（§3.5 第 7 条），不静默重建。
- 日志：1 MiB × 3 轮转；不记录对话内容、命令全文、CSRF/token 值。

### 3.10 计划任务脚本（PS 5.1 + 7，纯 ASCII）

- 任务：根路径 `\`，名称 `agy-guard-compact-IdleScan`；描述字段写入标记 `agy-guard-compact:v1:<插件根>`。
- `Register-AgcIdleTask.ps1`：`[CmdletBinding(SupportsShouldProcess)]`，参数 `-IntervalMinutes 5`、`-PythonwPath`（自动解析，拒绝 `WindowsApps` 存根）、`-PluginRoot`（默认 `$PSScriptRoot\..`）、`-DryRun`。动作 `pythonw.exe -I -B "<root>\bin\agc-idle-scan.py"`（路径含空格/中文正确加引号）；触发器 `New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes N)`（省略 Duration = 无限重复）；设置 `-MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries`；主体当前用户 `-LogonType Interactive -RunLevel Limited`。同名任务存在且描述标记不属于本插件 → 拒绝覆盖并退出非零。
- `Unregister-AgcIdleTask.ps1`：只删除描述标记匹配的任务；不存在返回 0；`-DryRun`。
- `Get-AgcStatus.ps1`：严格只读（python 解析、agy 版本、启用状态、任务状态、通道记录、待核验会话数、日志末 20 行）。
- `Set-AgcChannel.ps1`：唯一写 `channels.json` 的工具，`-WhatIf` 支持。
- 测试通过注入的模拟函数（脚本内 `$script:Impl` 可被测试替换，或 `-DryRun` 输出 JSON 计划）验证参数绑定、中文空格路径、触发器、重复执行、非本插件同名任务拒动；`-DryRun`/`-WhatIf` 零写入。

---

## 4. Fail-Open 准则

1. PreToolUse 入口顶层 `try/except BaseException` → **无输出**、退出码 0；Stop 入口兜底 → `{}`、退出码 0；stdout 永不出现多于一个 JSON 对象。
2. hook 中禁止交互输入、网络访问、等待子进程。
3. Stop 永不输出 `decision`。
4. SQLite 只读、禁 `immutable`；失败即跳过。
5. scan/worker 任何异常 → 记日志、退出码 0。
6. “不确定 → `force_ask`” 仅用于已识别的高危命令目标不可解析或执行型工具无法检查；解析器自身异常 → 无输出（交由宿主原生审批）。
7. 有副作用的后台动作一律取保守方向（跳过/停用），无副作用的护栏取放行方向。

---

## 5. 测试

### 5.1 隔离（A-B6、B-B8）
- `tests/_helpers.py` 的 `IsolatedTestCase`：`setUpClass` **先**捕获真实根（`os.path.expanduser('~')`、真实 `LOCALAPPDATA`），再创建 `D:` 或 `%TEMP%` 下的临时根，设置 `AGC_GEMINI_DIR/AGC_STATE_DIR/LOCALAPPDATA/USERPROFILE/HOME/TEMP/TMP`，清除继承的其他 `AGC_*` 后**显式设置 `AGC_TEST_MODE=1`**，并保证所有子进程（hook、worker、scan、PowerShell 脚本）继承这份环境；`AGC_AGY_BIN` 指向测试桩；`PATH` 剔除含真实 `agy.exe` 的目录；未提供桩时任何真实发现函数直接抛错。
- `agc.common.env` 在 `AGC_TEST_MODE=1` 时，若解析结果落在捕获的真实根下 → `raise`（运行期断言，不放在 `tests/__init__.py` 顶层）。
- 计划任务只测 `-DryRun`/模拟接口；禁止真实注册。

### 5.2 测试文件

| 文件 | 所有者 | 覆盖 |
|---|---|---|
| `test_guard_extract.py` | W1 | F4/F5 全部形态：直接/惰性、`Arguments` 多层字符串、`commands` 字符串数组/混合、后项命中、`verify` 两形态、`agy-fast_fast` 服务器名、非 agy-fast 同名工具、损坏输入忽略、`A-UNCHK`、`base_unknown` |
| `test_guard_delete.py` | W1 | 规则表每行正反例；模型 cwd 在工作区外、同前缀兄弟目录、junction 下不存在叶子（`mklink /J`）、多目标、`.git` 子路径、`C:\Data\*`、`.\dist\*`、`-WhatIf`、`-Recurse:$false`、反引号、模块限定名、`rd/s/q`、robocopy、编码命令（含 `-ep` 不误判）、`cd` 后相对路径、UNC 不触网 |
| `test_guard_secret.py` | W1 | 逐目标判定、样例与真文件混合、全部机密路径与读取器 |
| `test_guard_vcs_sql.py` | W1 | git 全局参数、refspec 目的端、`feat/main-fix` 反例、SQL 执行上下文正反例、compose volumes |
| `test_guard_contract.py` | W1 | 子进程从无关 cwd 跑 `hooks\pre_tool.py`：空/垃圾/超大/非 dict stdin → **0 字节**；命中输出仅含 `decision`+`reason`；永不出现 `allow`/`overwrite`/`{}`；reason 不含命令文本；冷启动 30 次统计 p50/p95；stderr 为空 |
| `test_compact_store.py` | W2 | F8 镜像行过滤与跨库同 cid、`-1` 索引、缺日志、URI 全形态、时间戳、阶梯尾读与截断尾行、`/compact <msg>`、`status != DONE`、pbtxt 标题含 archived、WAL 只读库（断言写语句失败） |
| `test_compact_flow.py` | W2 | 双阈值；兜底三例（无 job → 不选、过期 job → 不选、有效 job → 选且锁内复核）；job 消费改名、冷却、去重、发送前复核（批内用户续聊放弃）、启用判定全分支（BOM、坏类型、缺条目、目录缺失、旧副本路径） |
| `test_compact_channels.py` | W2 | ACP 桩（Python 实现）：正常、静默、满管、服务端权限请求被拒、仅回显、旧 CHECKPOINT 不算；**prompt 前失败 → 可重试**；**prompt 发出后断流/EOF → unresolved + 停用**；**延迟落盘（CHECKPOINT 在期限内晚到 → ok；超期 → unresolved）**；**先普通回复再 CHECKPOINT → 不算成功**；**CHECKPOINT 先落盘、普通回复在后续轮询中再落盘 → 不得在第一次看到 CHECKPOINT 时过早判成功（须持续观察到期限或稳定窗口结束）**；CHECKPOINT 后出现回复 → 不算成功；超时；生效集合与版本失效；遗留 in_flight 两种 phase |
| `test_compact_stop.py` | W2 | Stop 各分支；job 文件；spawn creationflags（mock）；`cmd /c` 非阻塞管道 E2E（hook 在 < 1 s 内返回） |
| `test_lock_state.py` | W2 | 锁互斥与异常退出重获；原子写重试；损坏处理；裁剪保留 |
| `test_ps_scripts.py` | W2 | pwsh 与 powershell 分别：AST 解析、`-DryRun` JSON 计划断言、中文空格路径、同名非本插件任务拒动（模拟）、`-WhatIf` |
| `test_manifest.py` | W3 | `plugin.json`/`hooks.json` 合法；hooks 只含两类事件；matcher 精确值；引用文件存在；禁存在路径；全仓库生产代码无 `fcntl`、无 `"allow"` 输出、无 `immutable=1` |
| `test_failopen_e2e.py` | W3 | 模拟 ImportError、只读库锁定、config 损坏、state 损坏、无 pythonw → 两个 hook 行为符合 §4 |

---

## 6. 验收标准（阶段 4 Codex 逐条签署）

1. §1.2 删除清单全部完成；生产路径（`agc/ hooks/ bin/ scripts/ plugin.json hooks.json`）中 `git grep -nE "fcntl|systemd|launchd|caveman|session-start|t3 thread|/usr/bin|\.local/bin"` 无命中。
2. `plugin.json` + `hooks.json` 合法；`agy plugin validate . --strict` 通过（若该命令对临时目录有写副作用则改为只读等价检查并说明）；无 `rules/ skills/ mcp_config.json`。
3. 全量单测在本机 Windows Python 3.13 通过（`-W error::ResourceWarning`）；如有 3.12 则同样通过。
4. 护栏：§3.1 规则表每行 ≥1 正例 + ≥1 反例；非命中 0 字节；无 `allow`/`overwrite`/`{}` 输出。
5. 压缩：F8/F9/F11/F17/F18 均有回归测试；出厂所有通道 `pending_manual`；“最多一次”事务与事故停用有测试。
6. Fail-open：§4 全部条款有测试。
7. PowerShell 脚本在 5.1 与 7 下解析通过；`-DryRun` 零系统变更。
8. 未修改仓库外文件；diff 仅含白名单路径；提交符合 `BRANCH_TASK_RULES.md`。
9. README：安装、配置项（含计划任务/桌面端不继承临时 shell 环境变量的说明与持久化方式）、通道矩阵与核验步骤、人工核验项、卸载、**成本提示**（400k 越过部分模型 200k 长上下文计价分界；`/compact` 本身亦消耗配额；不把 API 价目直接套用到所有套餐）。

## 7. 人工核验项（需用户亲自或明确授权执行）

| 编号 | 内容 |
|---|---|
| M1 | 一次性**低上下文**会话：(a) CLI 会话经 ACP `/compact` 产生新结构化 CHECKPOINT 且无普通模型回合/工具执行；(b) 桌面 LS 运行时 `agy acp --app-data-dir antigravity` 能否加载桌面会话、是否与 LS 冲突、是否产生 CHECKPOINT。通过后以 `Set-AgcChannel.ps1` 按存储启用 |
| M2 | 安装后在**桌面端与 CLI 分别**对照“未装插件”基线：普通审批、缓存审批、deny、force_ask 行为；**空输出既不误拒也不自动授权**；Stop 无续跑；日志频率；与 agy-fast 共存；`AGC_DEBUG_PAYLOAD_LOG` 确认真实工具名后收窄 matcher |
| M3 | 真实注册计划任务并观察一次巡检日志 |
| M4 | 安装到 `~/.gemini/config/plugins/agy-guard-compact` 并确认启用 |

## 8. 配置项

| 变量 | 默认 | 说明 |
|---|---|---|
| `AGC_IMMEDIATE_TOKENS` | `400000` | Stop 立即阈值（0 关闭，同时关闭 scan 兜底） |
| `AGC_IDLE_TOKENS` | `150000` | 闲置阈值（0 关闭闲置巡检） |
| `AGC_IDLE_MIN_SEC` | `900` | |
| `AGC_IDLE_MAX_SEC` | `0` | 闲置上限（0 = 不限；可设以跳过过旧会话） |
| `AGC_STOP_DELAY_SEC` | `3` | |
| `AGC_JOB_TTL_SEC` | `600` | Stop job 有效期（巡检兜底只接管有效 job） |
| `AGC_VERIFY_STABLE_SEC` | `5` | 后验稳定窗口 |
| `AGC_COOLDOWN_SEC` | `1800` | |
| `AGC_COMPACT_TIMEOUT_SEC` | `240` | ACP 全程期限 |
| `AGC_VERIFY_TIMEOUT_SEC` | `120` | 后验期限 |
| `AGC_GEMINI_DIR` | `%USERPROFILE%\.gemini` | 配置根 |
| `AGC_STATE_DIR` | `%LOCALAPPDATA%\agy-guard-compact` | |
| `AGC_AGY_BIN` | 自动发现 | |
| `AGC_EXTRA_SAFE_ROOTS` | 空 | |
| `AGC_DISABLE_GUARD` / `AGC_DISABLE_COMPACT` | `0` | |
| `AGC_DEBUG_PAYLOAD_LOG` | 空 | |
| `AGC_PLUGIN_DIR_NAME` | 插件根目录名 | |

宿主（桌面端/CLI）与计划任务不继承临时 shell 变量：持久化用“用户环境变量”（README 给出 `[Environment]::SetEnvironmentVariable(...,'User')` 示例，由用户自行执行），或计划任务注册参数。

## 9. v1 → v2 会审处置对照

| 意见 | 处置 |
|---|---|
| A-B1 / B-B4 归属误诊 | 采纳：F8 更正，§3.3 以 `app_data_dir` 判归属 |
| A-B2 / B-B5 通道 | 采纳：删 agentapi；ACP 出厂未启用，核验记录 + 版本失效；桌面端如实定位为待 M1 |
| A-B3 / B-M8 后验与重复发送 | 采纳：§3.5 事务、in_flight、以 step_index 判新 CHECKPOINT、事故停用 |
| A-B4 / B-B3 agy-fast 提取 | 采纳：§2.3 |
| A-B5 / B-B2 安全根 | 采纳：§3.1 基准与授权分离 |
| A-B6 / B-B8 隔离与门禁 | 采纳：§5.1；规则文件 §5 重写；文档经哈希交接（规则 §1.3） |
| B-B1 `{}` → deny | 采纳：PreToolUse 空输出；M2 实机确认 |
| B-B6 复核竞态 | 采纳：§3.2/§3.3 |
| B-B7 immutable | 采纳：禁止 |
| A-M1 / B-M1 matcher | 采纳单组精确正则 + M2 采集；reason 不回显 |
| A-M2 / B-M2 / B-M3 / B-M4 词法与规则 | 采纳：§3.1 |
| A-M3 URI | 采纳：§3.4 |
| A-M4 / B-M9 尾读、ACP 客户端 | 采纳：§3.3/§3.5 |
| A-M5 / B-M10 启动与兜底 | 采纳：§3.6、scan 兜底 |
| A-M6 / B-M12 计划任务 | 采纳：根路径 + 描述标记 + 只读 doctor + 独立写工具 |
| A-M7 / B-m1 分片与清单 | 采纳：规则文件 §2/§3 |
| B-M5 性能 | 采纳：§3.1 导入白名单 |
| B-M7 Orca 自定义路径 | 采纳：§3.5、§3.7 解耦 |
| B-M11 / A-m1 锁与原子写 | 采纳：§3.8/§3.9 |
| B-M13 BOM / 正则 / 配置 | 采纳 |
| A-m2 闲置上限 | 采纳：默认改 0（不限），可配置 |
| §9 Q7 成本 | 采纳：README 提示（措辞按 A 的谨慎版本） |
| A 闭环复核 B3（v2.1） | 采纳：§3.5 区分 prompt 前/后失败，增量白名单判成功，unresolved 永久保留并停用 |
| A 闭环复核新增阻断（v2.1） | 采纳：§3.2(b) 兜底仅接管有效 Stop job |
| A 闭环小项（v2.1） | 采纳：统一 `A-UNCHK`；agy-fast 双词法取最严；`AGC_TEST_MODE=1` 显式传递；M1 记录基线 |
