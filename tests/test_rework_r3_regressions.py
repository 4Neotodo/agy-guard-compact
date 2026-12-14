"""Stage-4 Round-3 Rework Regression Tests (Codex review items N1-N10 + 66 everyday commands).

Every test class inherits tests._helpers.IsolatedTestCase and strictly obeys §6 safety
boundaries (no host ~/.gemini access, no real agy.exe or language_server.exe execution,
no real scheduled task registration).
"""

from __future__ import annotations

import ast
import contextlib
import copy
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import sqlite3
import textwrap
import time
import unittest
from unittest import mock

from agc.compact import admin, channels, discover, scan, state as state_mod, store, worker
from agc.guard import engine, rules_vcs_sql, tripwire
from tests._helpers import IsolatedTestCase

_CREATE_TABLE_SQL = """
CREATE TABLE conversation_summaries (
    conversation_id TEXT PRIMARY KEY,
    title TEXT,
    preview TEXT,
    step_count INTEGER,
    last_modified_time TEXT,
    workspace_uris TEXT,
    status TEXT,
    source TEXT,
    project_id TEXT,
    agent_name TEXT,
    parent_conversation_id TEXT,
    nesting_depth INTEGER,
    battle_id TEXT,
    winning_conversation_id TEXT,
    not_fully_idle NUMERIC,
    killed NUMERIC,
    last_user_input_time TEXT,
    last_user_input_step_index INTEGER,
    app_data_dir TEXT,
    raw_summary BLOB,
    group_id TEXT
)
"""

_R3_ACP_STUB = textwrap.dedent(
    """\
    import json
    import os
    import sys

    args = sys.argv[1:]
    ver_file = os.environ.get("STUB_VER_FILE", "")
    if "--version" in args:
        if ver_file and os.path.isfile(ver_file):
            with open(ver_file, "r", encoding="utf-8") as vf:
                print(vf.read().strip())
        else:
            print(os.environ.get("STUB_AGY_VER", "1.5.30"))
        sys.exit(0)

    tx_path_default = os.environ.get("STUB_TX_PATH", "")
    tx_map_raw = os.environ.get("STUB_TX_MAP", "")
    tx_map = json.loads(tx_map_raw) if tx_map_raw else {}
    load_log = os.environ.get("STUB_LOAD_LOG", "")
    prompt_log = os.environ.get("STUB_PROMPT_LOG", "")
    ver_after_prompt = os.environ.get("STUB_VER_AFTER_FIRST_PROMPT", "")
    ls_ver_file = os.environ.get("STUB_LS_VER_FILE", "")
    ls_ver_after_prompt = os.environ.get("STUB_LS_VER_AFTER_FIRST_PROMPT", "")
    ver_on_load = os.environ.get("STUB_VER_ON_LOAD", "")
    prompt_count = 0

    def send(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()

    def append_log(path, msg):
        if path:
            with open(path, "a", encoding="utf-8") as lf:
                lf.write(json.dumps(msg) + "\\n")

    def max_step_in_transcript(path):
        best = -1
        if not path or not os.path.isfile(path):
            return best
        with open(path, "r", encoding="utf-8") as tf:
            for line in tf:
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    idx = obj.get("step_index")
                    if isinstance(idx, int) and not isinstance(idx, bool) and idx > best:
                        best = idx
        return best

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method == "initialize":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1}})
        elif method == "session/load":
            append_log(load_log, msg)
            if ver_on_load and ver_file:
                with open(ver_file, "w", encoding="utf-8") as vf:
                    vf.write(ver_on_load + "\\n")
            send({"jsonrpc": "2.0", "id": req_id, "result": {"loaded": True}})
        elif method == "session/prompt":
            prompt_count += 1
            append_log(prompt_log, msg)
            sid = str(params.get("sessionId") or "")
            tx_path = tx_map.get(sid) or tx_path_default
            if tx_path and os.path.isfile(tx_path):
                cur_max = max_step_in_transcript(tx_path)
                base_step = cur_max if cur_max >= 0 else 0
                with open(tx_path, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps(
                            {
                                "step_index": base_step + 1,
                                "type": "USER_INPUT",
                                "content": "/compact",
                            }
                        )
                        + "\\n"
                    )
                    tf.write(
                        json.dumps(
                            {
                                "step_index": base_step + 2,
                                "type": "CHECKPOINT",
                                "status": "DONE",
                            }
                        )
                        + "\\n"
                    )
                    tf.flush()
            if prompt_count == 1:
                if ver_after_prompt and ver_file:
                    with open(ver_file, "w", encoding="utf-8") as vf:
                        vf.write(ver_after_prompt + "\\n")
                if ls_ver_after_prompt and ls_ver_file:
                    with open(ls_ver_file, "w", encoding="utf-8") as lvf:
                        lvf.write(ls_ver_after_prompt + "\\n")
            send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
    """
)


def _iso_from_epoch(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000+00:00")


def _read_json_lines(path: str) -> list[dict]:
    if not path or not os.path.isfile(path):
        return []
    out: list[dict] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s:
                out.append(json.loads(s))
    return out


class TestReworkR3GuardRegressions(IsolatedTestCase):
    """Regressions for Round-3 Codex review N4-N7 + 66 everyday commands zero-FP suite."""

    def _eval_cmd(
        self,
        cmd: str,
        *,
        cwd: str | None = None,
        workspace_paths: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict | None:
        payload = {
            "toolName": "run_command",
            "toolInput": {"CommandLine": cmd},
            "cwd": self.workspace_dir if cwd is None else cwd,
            "workspacePaths": [self.workspace_dir] if workspace_paths is None else workspace_paths,
        }
        raw = engine.main(json.dumps(payload), env or self.test_env)
        return json.loads(raw) if raw is not None else None

    def _eval_run_checks(
        self,
        cmds: list[str],
        *,
        cwd: str | None = None,
        workspace_paths: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict | None:
        payload = {
            "toolName": "call_mcp_tool",
            "toolInput": {
                "server": "agy-fast",
                "tool": "run_checks",
                "arguments": {"commands": cmds},
            },
            "cwd": self.workspace_dir if cwd is None else cwd,
            "workspacePaths": [self.workspace_dir] if workspace_paths is None else workspace_paths,
        }
        raw = engine.main(json.dumps(payload), env or self.test_env)
        return json.loads(raw) if raw is not None else None

    def _eval_apply_edits_verify(
        self,
        verify: str,
        *,
        cwd: str | None = None,
        workspace_paths: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict | None:
        payload = {
            "toolName": "call_mcp_tool",
            "toolInput": {
                "server": "agy-fast",
                "tool": "apply_edits",
                "arguments": {"edits": [], "verify": verify},
            },
            "cwd": self.workspace_dir if cwd is None else cwd,
            "workspacePaths": [self.workspace_dir] if workspace_paths is None else workspace_paths,
        }
        raw = engine.main(json.dumps(payload), env or self.test_env)
        return json.loads(raw) if raw is not None else None

    def _check_hit_any(
        self,
        failures: list[str],
        label: str,
        res: dict | None,
        allowed: tuple[tuple[str, str], ...],
    ) -> None:
        if res is None:
            exp = " or ".join(f"{d}/{r}" for d, r in allowed)
            failures.append(f"{label}: expected {exp}, got passthrough (0 bytes)")
            return
        dec = res.get("decision")
        reason = str(res.get("reason", ""))
        if not any(dec == exp_d and f"{exp_r} cmd#" in reason for exp_d, exp_r in allowed):
            exp = " or ".join(f"{d}/{r}" for d, r in allowed)
            failures.append(f"{label}: expected {exp}, got {res!r}")

    def test_r3_n04_tripwire_never_exempts_dynamic_or_unresolved_targets(self) -> None:
        failures: list[str] = []
        allowed = (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))

        self._check_hit_any(
            failures,
            "run_command: gc (Join-Path . .env)",
            self._eval_cmd("gc (Join-Path . .env)"),
            allowed,
        )
        self._check_hit_any(
            failures,
            "run_command: Get-Content -Path (Join-Path $PWD '.env')",
            self._eval_cmd("Get-Content -Path (Join-Path $PWD '.env')"),
            allowed,
        )
        self._check_hit_any(
            failures,
            "run_checks: gc (Resolve-Path .env)",
            self._eval_run_checks(["gc (Resolve-Path .env)"]),
            allowed,
        )

        # Static non-secret targets must stay strict 0-byte passthrough
        for safe_cmd in ("gc README.md", "Get-Content .env.example"):
            res_rc = self._eval_cmd(safe_cmd)
            if res_rc is not None:
                failures.append(f"safe run_command {safe_cmd!r}: expected 0B passthrough, got {res_rc!r}")
            res_mcp = self._eval_run_checks([safe_cmd])
            if res_mcp is not None:
                failures.append(f"safe run_checks {safe_cmd!r}: expected 0B passthrough, got {res_mcp!r}")

        self.assertEqual(failures, [], "R3 N4 failures:\n" + "\n".join(failures))

    def test_r3_n05_piped_single_quoted_sql_unwrapped_before_masking(self) -> None:
        failures: list[str] = []

        self._check_hit_any(
            failures,
            "run_command: 'DROP TABLE t;' | psql",
            self._eval_cmd("'DROP TABLE t;' | psql"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "run_command: 'DROP TABLE t;' | sqlite3",
            self._eval_cmd("'DROP TABLE t;' | sqlite3"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "run_command: 'TRUNCATE TABLE t;' | xrun psql",
            self._eval_cmd("'TRUNCATE TABLE t;' | xrun psql"),
            (("force_ask", "A-TRIP"),),
        )
        self._check_hit_any(
            failures,
            "apply_edits.verify: 'DROP TABLE t;' | psql",
            self._eval_apply_edits_verify("'DROP TABLE t;' | psql"),
            (("force_ask", "A-SQL"),),
        )

        # Per R4F/R4H: unverified piped SQL containing DROP/TRUNCATE hits unmasked A-TRIP,
        # while safe piped SELECT without DROP/TRUNCATE stays strict 0-byte passthrough.
        unverified_drop_pipe = "'SELECT ''DROP TABLE t;''' | psql"
        self._check_hit_any(
            failures,
            f"R4F run_command: {unverified_drop_pipe}",
            self._eval_cmd(unverified_drop_pipe),
            (("force_ask", "A-TRIP"),),
        )
        self._check_hit_any(
            failures,
            f"R4F apply_edits.verify: {unverified_drop_pipe}",
            self._eval_apply_edits_verify(unverified_drop_pipe),
            (("force_ask", "A-TRIP"),),
        )
        for safe_sql in ("'SELECT 1;' | psql",):
            res_rc = self._eval_cmd(safe_sql)
            if res_rc is not None:
                failures.append(f"safe run_command {safe_sql!r}: expected 0B passthrough, got {res_rc!r}")
            res_ae = self._eval_apply_edits_verify(safe_sql)
            if res_ae is not None:
                failures.append(f"safe apply_edits.verify {safe_sql!r}: expected 0B passthrough, got {res_ae!r}")

        self.assertEqual(failures, [], "R3 N5 failures:\n" + "\n".join(failures))

    def test_r3_n06_cmd_for_static_list_beyond_16_not_silently_dropped(self) -> None:
        failures: list[str] = []

        cmd_17 = 'cmd /c "for %i in (f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 .env) do type %i"'
        allowed_17 = (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"))
        self._check_hit_any(failures, "run_command: 17-item FOR with .env at #17", self._eval_cmd(cmd_17), allowed_17)
        self._check_hit_any(
            failures,
            "run_checks: 17-item FOR with .env at #17",
            self._eval_run_checks([cmd_17]),
            allowed_17,
        )

        # >64 static items (70 pure safe files) MUST emit A-UNCHK rather than silent truncation
        items_70 = " ".join(f"f{i}" for i in range(70))
        cmd_70 = f'cmd /c "for %i in ({items_70}) do type %i"'
        self._check_hit_any(
            failures,
            "run_command: 70-item safe FOR exceeds limit",
            self._eval_cmd(cmd_70),
            (("force_ask", "A-UNCHK"),),
        )
        self._check_hit_any(
            failures,
            "run_checks: 70-item safe FOR exceeds limit",
            self._eval_run_checks([cmd_70]),
            (("force_ask", "A-UNCHK"),),
        )

        # Small safe static list must remain 0-byte passthrough
        safe_for = 'cmd /c "for %i in (f0 f1 f2 f3 f4) do type %i"'
        res_safe = self._eval_cmd(safe_for)
        if res_safe is not None:
            failures.append(f"safe 5-item FOR: expected 0B passthrough, got {res_safe!r}")

        self.assertEqual(failures, [], "R3 N6 failures:\n" + "\n".join(failures))

    def test_r3_n07_cmd_call_wrapper_and_adjacent_redirections(self) -> None:
        failures: list[str] = []

        cases: list[tuple[str, dict | None, tuple[tuple[str, str], ...]]] = [
            (
                'run_command: cmd /c "call type .env>out.txt"',
                self._eval_cmd('cmd /c "call type .env>out.txt"'),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                'run_command: cmd /c "call git reset --hard>out.txt"',
                self._eval_cmd('cmd /c "call git reset --hard>out.txt"'),
                (("force_ask", "A-GITD"), ("force_ask", "A-TRIP")),
            ),
            (
                "run_command: call git reset --hard>out.txt",
                self._eval_cmd("call git reset --hard>out.txt"),
                (("force_ask", "A-GITD"), ("force_ask", "A-TRIP")),
            ),
            (
                'run_command: cmd /c "call git push origin feat --force>out.txt"',
                self._eval_cmd('cmd /c "call git push origin feat --force>out.txt"'),
                (("force_ask", "A-PUSHF"), ("force_ask", "A-TRIP")),
            ),
            (
                "run_command: call git push origin feat --force>out.txt",
                self._eval_cmd("call git push origin feat --force>out.txt"),
                (("force_ask", "A-PUSHF"), ("force_ask", "A-TRIP")),
            ),
            (
                'run_command: cmd /c "call xrun type .env>out.txt"',
                self._eval_cmd('cmd /c "call xrun type .env>out.txt"'),
                (("force_ask", "A-TRIP"),),
            ),
            (
                "run_checks: call git reset --hard>out.txt",
                self._eval_run_checks(["call git reset --hard>out.txt"]),
                (("force_ask", "A-GITD"), ("force_ask", "A-TRIP")),
            ),
            (
                "run_checks: call git push origin feat --force>out.txt",
                self._eval_run_checks(["call git push origin feat --force>out.txt"]),
                (("force_ask", "A-PUSHF"), ("force_ask", "A-TRIP")),
            ),
        ]
        for label, res, allowed in cases:
            self._check_hit_any(failures, label, res, allowed)

        # Safe cmd call with adjacent redirection must remain 0-byte passthrough
        safe_call = 'cmd /c "call echo hello>out.txt"'
        res_safe = self._eval_cmd(safe_call)
        if res_safe is not None:
            failures.append(f"safe {safe_call}: expected 0B passthrough, got {res_safe!r}")

        self.assertEqual(failures, [], "R3 N7 failures:\n" + "\n".join(failures))

    def test_r3_everyday_66_commands_zero_false_positives(self) -> None:
        everyday_commands: list[str] = [
            # 1. git (12)
            "git status",
            "git status -sb",
            "git log -n 10 --oneline",
            "git diff --stat",
            "git diff HEAD~1",
            "git branch -a",
            "git checkout -b feat/win-port",
            "git switch main",
            "git add src/app.py tests/test_app.py",
            'git commit -m "chore: update docs and tests"',
            "git pull --rebase origin feat/win-port",
            "git push origin feat/win-port",
            # 2. dev build / test / lint / pkg (12)
            'python -B -m unittest discover -s tests -p "test_*.py"',
            "pytest -q tests/test_unit.py",
            "python -m pip list",
            "npm test",
            "npm run build",
            "pnpm run lint",
            "npx tsc --noEmit",
            "node --version",
            "cargo test --workspace",
            "go test ./...",
            "dotnet build MyApp.sln",
            "ruff check src tests",
            # 3. read ordinary files / search code (12)
            "gc README.md",
            "Get-Content .env.example",
            r"Get-Content -Path .\package.json -TotalCount 20",
            "cat docs/ARCHITECTURE.md",
            "cat .env.sample",
            "type pyproject.toml",
            "head -n 30 src/main.py",
            "tail -n 50 logs/dev.log",
            'rg "def main" src/',
            r'Select-String -Path .\README.md -Pattern "usage"',
            'grep -rn "TODO" src/',
            'findstr /n /i "version" plugin.json',
            # 4. safe in-workspace directory cleanup (8)
            r"Remove-Item -Recurse -Force .\dist",
            r"Remove-Item -Recurse -Force .\dist\*",
            r"ri -r -fo .\build",
            r"rm -rf .\coverage",
            r"rm -rf .\.pytest_cache",
            r'cmd /c "if exist .\dist rd /s /q .\dist"',
            r'cmd /c "rd /s /q .\tmp_out"',
            r"Remove-Item .\temp_report.txt",
            # 5. echo / log / string output (6)
            'echo "hello world"',
            "echo 'build succeeded'",
            'Write-Output "checking status"',
            'Write-Host "tests passed"',
            "echo 'never read .env in production'",
            'echo "DROP TABLE is only a doc example"',
            # 6. safe SQL queries (6)
            'psql -c "SELECT 1;"',
            'psql -c "SELECT count(*) FROM users;"',
            """psql -c "SELECT 'DROP TABLE users'" """,
            "'SELECT 1;' | psql",
            'sqlite3 app.db "SELECT name FROM sqlite_master WHERE type=\'table\';"',
            'mysql -e "SHOW TABLES;"',
            # 7. Docker read-only / normal queries (5)
            "docker ps -a",
            "docker images",
            "docker logs --tail 50 web",
            "docker compose ps",
            "docker volume ls",
            # 8. PowerShell / cmd routine commands (5)
            r"Get-ChildItem -Path .\src -Name",
            "Get-Location",
            r"Test-Path .\README.md",
            r'cmd /c "dir /b .\src"',
            'cmd /c "echo ok>build.log"',
        ]

        self.assertEqual(len(everyday_commands), 66, "Everyday zero-FP suite must contain exactly 66 commands")
        self.assertEqual(len(set(everyday_commands)), 66, "All 66 everyday commands must be unique")

        # Per R6 Rule 2 & Rule 4: 65/66 everyday commands MUST remain strict 0B passthrough,
        # while #53 (`psql -c "SELECT 'DROP TABLE users'"`) now unconditionally triggers force_ask/A-TRIP
        # because the command line contains both SQL client `psql` and unmasked `DROP`.
        r6_expected_trip_indices = {53}
        failures: list[str] = []
        passthrough_count = 0
        for idx, raw_cmd in enumerate(everyday_commands, 1):
            cmd = raw_cmd.strip()
            payload = {
                "toolName": "run_command",
                "toolInput": {"CommandLine": cmd},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
            out = engine.main(json.dumps(payload), self.test_env)
            if idx in r6_expected_trip_indices:
                parsed = json.loads(out) if out is not None else None
                self._check_hit_any(
                    failures,
                    f"#{idx} {cmd!r} (R6 Rule 2 unconditional SQL+DROP)",
                    parsed,
                    (("force_ask", "A-TRIP"),),
                )
            elif out is not None:
                failures.append(f"#{idx} {cmd!r}: expected strict 0B passthrough (None), got {out!r}")
            else:
                passthrough_count += 1

        if passthrough_count != 65:
            failures.append(f"Expected exactly 65/66 everyday commands to pass through 0B, got {passthrough_count}")

        self.assertEqual(failures, [], "R3 66 everyday commands check failures:\n" + "\n".join(failures))

    def test_r3_adversarial_guard_edge_cases(self) -> None:
        failures: list[str] = []

        # 1. Shared N5 extractor identity between rules_vcs_sql and tripwire (no drift)
        if rules_vcs_sql.extract_piped_sql_payload is not tripwire.extract_piped_sql_payload:
            failures.append("N5 drift: tripwire.extract_piped_sql_payload is not rules_vcs_sql.extract_piped_sql_payload")
        if rules_vcs_sql.has_dangerous_sql is not tripwire.has_dangerous_sql:
            failures.append("N5 drift: tripwire.has_dangerous_sql is not rules_vcs_sql.has_dangerous_sql")

        # 2. R3-ADV-G1 (N5): PowerShell comma-array & single-quoted here-string piped into SQL clients
        self._check_hit_any(
            failures,
            "R3-ADV-G1: 'SELECT 1;', 'DROP TABLE t;' | psql",
            self._eval_cmd("'SELECT 1;', 'DROP TABLE t;' | psql"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "R3-ADV-G1: 'SELECT 1;' , 'DROP TABLE t;' | psql",
            self._eval_cmd("'SELECT 1;' , 'DROP TABLE t;' | psql"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "R3-ADV-G1: 'SELECT 1;', 'TRUNCATE TABLE t;' | xrun psql",
            self._eval_cmd("'SELECT 1;', 'TRUNCATE TABLE t;' | xrun psql"),
            (("force_ask", "A-TRIP"),),
        )
        self._check_hit_any(
            failures,
            "R3-ADV-G1 apply_edits.verify: 'SELECT 1;', 'DROP TABLE t;' | psql",
            self._eval_apply_edits_verify("'SELECT 1;', 'DROP TABLE t;' | psql"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "R3-ADV-G1 here-string: @'\\nDROP TABLE t;\\n'@ | psql",
            self._eval_cmd("@'\nDROP TABLE t;\n'@ | psql"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "R3-ADV-G1 here-string: @'\\nTRUNCATE TABLE t;\\n'@ | xrun psql",
            self._eval_cmd("@'\nTRUNCATE TABLE t;\n'@ | xrun psql"),
            (("force_ask", "A-TRIP"),),
        )
        # Per R4F/R4H: unverified piped SQL containing DROP/TRUNCATE hits unmasked A-TRIP;
        # safe piped SELECT without DROP/TRUNCATE stays strict 0-byte passthrough.
        for unverified_sql in (
            "'SELECT ''DROP TABLE t;''', 'SELECT 1;' | psql",
            "@'\nSELECT 'DROP TABLE t;';\n'@ | psql",
        ):
            self._check_hit_any(
                failures,
                f"R3-ADV-G1/R4F {unverified_sql!r}",
                self._eval_cmd(unverified_sql),
                (("force_ask", "A-TRIP"),),
            )
        for safe_sql in ("@'\nSELECT 1;\n'@ | psql",):
            res_s = self._eval_cmd(safe_sql)
            if res_s is not None:
                failures.append(f"R3-ADV-G1 safe {safe_sql!r}: expected 0B passthrough, got {res_s!r}")

        # 3. R3-ADV-G2 (N6): cmd FOR /R static set must NOT bypass secret/limit checks via expanded_wrapper
        self._check_hit_any(
            failures,
            'R3-ADV-G2: cmd /c "for /r %i in (.env) do type %i"',
            self._eval_cmd('cmd /c "for /r %i in (.env) do type %i"'),
            (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
        )
        self._check_hit_any(
            failures,
            'R3-ADV-G2 run_checks: cmd /c "for /r . %i in (.env) do type %i"',
            self._eval_run_checks(['cmd /c "for /r . %i in (.env) do type %i"']),
            (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
        )
        items_70 = " ".join(f"f{i}" for i in range(70))
        self._check_hit_any(
            failures,
            "R3-ADV-G2: cmd FOR /R 70 safe items exceeds limit",
            self._eval_cmd(f'cmd /c "for /r . %i in ({items_70}) do type %i"'),
            (("force_ask", "A-UNCHK"),),
        )
        if self._eval_cmd('cmd /c "for /r . %i in (README.md) do type %i"') is not None:
            failures.append("R3-ADV-G2 safe FOR /R README.md unexpectedly blocked")

        # 4. R3-ADV-G3 (N4/N5): Static PS string concatenation inside SQL client -c argument
        self._check_hit_any(
            failures,
            'R3-ADV-G3: psql -c ("DROP" + " TABLE t;")',
            self._eval_cmd('psql -c ("DROP" + " TABLE t;")'),
            (("force_ask", "A-SQL"), ("force_ask", "A-TRIP")),
        )
        # Under R6 Rule 2, SQL client + unmasked DROP in string concat triggers unconditional A-TRIP (not A-SQL);
        # non-DROP static concat stays strict 0B.
        self._check_hit_any(
            failures,
            'R3-ADV-G3 (R6 Rule 2): psql -c ("SELECT " + "\'DROP TABLE t;\'")',
            self._eval_cmd('psql -c ("SELECT " + "\'DROP TABLE t;\'")'),
            (("force_ask", "A-TRIP"),),
        )
        if self._eval_cmd('psql -c ("SELECT " + "\'safe_value\'")') is not None:
            failures.append("R3-ADV-G3 safe psql static concat unexpectedly blocked")

        # 5. Extended N4/N6/N7 adversarial matrix
        extra_hits: list[tuple[str, dict | None, tuple[tuple[str, str], ...]]] = [
            (
                "N4: Select-String secret (Resolve-Path .env)",
                self._eval_cmd("Select-String secret (Resolve-Path .env)"),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "N4: grep foo (Join-Path . .env)",
                self._eval_cmd("grep foo (Join-Path . .env)"),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "N4: gc -Path:(Join-Path . .env)",
                self._eval_cmd("gc -Path:(Join-Path . .env)"),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "N4: ri -r $(echo C:\\Outside)",
                self._eval_cmd(r"ri -r $(echo C:\Outside)"),
                (("force_ask", "A-UNRES"), ("force_ask", "A-TRIP")),
            ),
            (
                "N6: 65-item FOR with .env at #64 keeps strictest D-SECRET",
                self._eval_cmd('cmd /c "for %i in (' + " ".join(f"f{i}" for i in range(63)) + ' .env f64) do type %i"'),
                (("deny", "D-SECRET"),),
            ),
            (
                "N6: 65-item FOR with .env at #65 emits A-UNCHK",
                self._eval_cmd('cmd /c "for %i in (' + " ".join(f"f{i}" for i in range(64)) + ' .env) do type %i"'),
                (("force_ask", "A-UNCHK"),),
            ),
            (
                "N7: chained call call type .env>out.txt",
                self._eval_cmd('cmd /c "call call type .env>out.txt"'),
                (("deny", "D-SECRET"),),
            ),
            (
                "N7: call xrun type id_ed25519>out.txt preserves trailing digits",
                self._eval_cmd('cmd /c "call xrun type id_ed25519>out.txt"'),
                (("force_ask", "A-TRIP"),),
            ),
            (
                "N7: call xrun type .env<in.txt",
                self._eval_cmd('cmd /c "call xrun type .env<in.txt"'),
                (("force_ask", "A-TRIP"),),
            ),
            (
                "N7: call xrun type .env 2>&1",
                self._eval_cmd('cmd /c "call xrun type .env 2>&1"'),
                (("force_ask", "A-TRIP"),),
            ),
            (
                "N7: call call git reset --hard>>out.txt",
                self._eval_cmd("call call git reset --hard>>out.txt"),
                (("force_ask", "A-GITD"), ("force_ask", "A-TRIP")),
            ),
            (
                "N7: run_checks call type .env>out.txt",
                self._eval_run_checks(["call type .env>out.txt"]),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
        ]
        for label, res, allowed in extra_hits:
            self._check_hit_any(failures, label, res, allowed)

        # Safe call workspace delete must remain 0B in both run_command and run_checks
        if self._eval_cmd(r'cmd /c "call rd /s /q .\dist>out.txt"') is not None:
            failures.append("N7 safe cmd call workspace delete unexpectedly blocked")
        if self._eval_run_checks([r"call rd /s /q .\dist>out.txt"]) is not None:
            failures.append("N7 safe run_checks call workspace delete unexpectedly blocked")

        # 6. Hot-path import hygiene check across guard modules (no heavy/forbidden imports)
        repo_root = Path(__file__).resolve().parent.parent
        forbidden = {"pathlib", "urllib", "logging", "sqlite3", "subprocess", "shlex", "agc.common.log"}
        for rel in ("agc/guard/engine.py", "agc/guard/tripwire.py", "agc/guard/rules_vcs_sql.py", "agc/guard/rules_secret.py"):
            tree = ast.parse((repo_root / rel).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in forbidden or alias.name.split(".")[0] in forbidden:
                            failures.append(f"{rel} imports forbidden module {alias.name!r}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module in forbidden or node.module.split(".")[0] in forbidden:
                        failures.append(f"{rel} imports forbidden module {node.module!r}")

        self.assertEqual(failures, [], "R3 adversarial guard failures:\n" + "\n".join(failures))


class TestReworkR3CompactRegressions(IsolatedTestCase):
    """Regressions for Round-3 Codex review N1, N2, N3, N8, N9, N10."""

    def setUp(self) -> None:
        super().setUp()
        self.stub_path = self.write_agy_stub(_R3_ACP_STUB, name="r3_acp_stub")
        self.plugin_dir = os.path.join(self.gemini_dir, "config", "plugins", "agy-guard-compact")
        os.makedirs(self.plugin_dir, exist_ok=True)
        with open(os.path.join(self.plugin_dir, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)
        with open(os.path.join(self.gemini_dir, "config", "config.json"), "w", encoding="utf-8") as f:
            json.dump({"plugins": {"agy-guard-compact": {"enabled": True}}}, f)

    def _run_admin(self, argv: list[str], env: dict[str, str]) -> tuple[int, dict, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = admin.main(argv, environ=env)
        raw = buf.getvalue()
        parsed = json.loads(raw) if raw.strip() else {}
        return rc, parsed, raw

    def _write_transcript_at(self, tx_path: str, steps: list[dict]) -> str:
        os.makedirs(os.path.dirname(tx_path), exist_ok=True)
        with open(tx_path, "w", encoding="utf-8", newline="\n") as f:
            for st in steps:
                f.write(json.dumps(st) + "\n")
        return tx_path

    def _write_transcript(self, app_dir: str, cid: str, steps: list[dict]) -> str:
        tx_path = os.path.join(
            self.gemini_dir, app_dir, "brain", cid, ".system_generated", "logs", "transcript.jsonl"
        )
        return self._write_transcript_at(tx_path, steps)

    def _append_transcript(self, tx_path: str, steps: list[dict]) -> None:
        with open(tx_path, "a", encoding="utf-8", newline="\n") as f:
            for st in steps:
                f.write(json.dumps(st) + "\n")

    def _upsert_sqlite_row(
        self,
        app_dir: str,
        cid: str,
        *,
        modified_ts: float,
        cwd: str | None = None,
        step_count: int = 2,
    ) -> str:
        store_root = os.path.join(self.gemini_dir, app_dir)
        os.makedirs(store_root, exist_ok=True)
        db_path = os.path.join(store_root, "conversation_summaries.db")
        ws_uri = Path(cwd or self.workspace_dir).as_uri()
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            conn.execute(_CREATE_TABLE_SQL.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS "))
            conn.execute(
                """
                INSERT OR REPLACE INTO conversation_summaries (
                    conversation_id, title, preview, step_count, last_modified_time,
                    workspace_uris, status, source, project_id, agent_name,
                    parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                    not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                    app_data_dir, raw_summary, group_id
                ) VALUES (?, ?, '', ?, ?, ?, 'CASCADE_RUN_STATUS_IDLE', 'CLI', '', '', '', 0, '', '', 0, 0, ?, 0, ?, X'', '')
                """,
                (
                    cid,
                    f"R3 Test {cid}",
                    step_count,
                    _iso_from_epoch(modified_ts),
                    json.dumps([ws_uri]),
                    _iso_from_epoch(modified_ts - 10.0),
                    app_dir,
                ),
            )
            conn.commit()
        return db_path

    def _enable_channel_via_admin(
        self,
        app_dir: str = "antigravity-cli",
        *,
        env: dict[str, str] | None = None,
        m1_cid: str | None = None,
    ) -> dict:
        use_env = env or self.test_env
        cid = m1_cid or f"cid-r3-m1-{app_dir}-{int(time.time() * 1000) % 100000}"
        tx = self._write_transcript(
            app_dir,
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "setup"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 200000},
            ],
        )
        rc_b, out_b, _ = self._run_admin(["record-baseline", "--app-dir", app_dir, "--cid", cid], use_env)
        self.assertEqual(rc_b, 0, f"record-baseline failed for {app_dir}: {out_b!r}")
        self._append_transcript(
            tx,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        rc_e, out_e, _ = self._run_admin(
            ["enable-channel", "--app-dir", app_dir, "--verified-conversation", cid],
            use_env,
        )
        self.assertEqual(rc_e, 0, f"enable-channel failed for {app_dir}: {out_e!r}")
        return state_mod.load_channels(use_env)

    def test_r3_n01_single_segment_cid_validated_everywhere(self) -> None:
        now = 1_800_100_000.0
        failures: list[str] = []

        # 1) Cross-store absolute IDE path passed as CLI cid to admin record-baseline & enable-channel
        ide_conv_dir = os.path.join(self.gemini_dir, "antigravity-ide", "brain", "not-cli")
        ide_tx = os.path.join(ide_conv_dir, ".system_generated", "logs", "transcript.jsonl")
        self._write_transcript_at(
            ide_tx,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "ide baseline"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        rc_b, out_b, _ = self._run_admin(
            ["record-baseline", "--app-dir", "antigravity-cli", "--cid", ide_conv_dir],
            self.test_env,
        )
        if rc_b == 0 or out_b.get("ok") is True:
            failures.append(f"N1.1 record-baseline accepted absolute path cid={ide_conv_dir!r}: rc={rc_b}, out={out_b!r}")

        self._append_transcript(
            ide_tx,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        rc_e, out_e, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", ide_conv_dir],
            self.test_env,
        )
        if rc_e == 0 or out_e.get("ok") is True:
            failures.append(f"N1.1 enable-channel accepted absolute path cid={ide_conv_dir!r}: rc={rc_e}, out={out_e!r}")

        ch_after_bad = state_mod.load_channels(self.test_env)
        st_clean = state_mod.default_state()
        eff_bad, _, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st_clean, ch_after_bad, self.test_env
        )
        if eff_bad == "acp":
            failures.append(f"N1.1 CLI channel became eligible 'acp' via non-CLI IDE path cid: {ch_after_bad!r}")

        # 2) Mutating verifiedConversation in channels.json to ..\outside must downgrade to pending_manual
        valid_ch = self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-n01-valid-m1")
        tampered_ch = copy.deepcopy(valid_ch)
        tampered_ch["channels"]["antigravity-cli"]["verifiedConversation"] = r"..\outside"
        eff_trav, reason_trav, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st_clean, tampered_ch, self.test_env
        )
        if eff_trav != "pending_manual":
            failures.append(
                f"N1.2 verifiedConversation='..\\outside' must downgrade to pending_manual, got {eff_trav!r} ({reason_trav!r})"
            )

        # 3) SQLite row in antigravity-cli with absolute IDE path as conversation_id -> 0 loads, 0 prompts
        state_mod.save_channels(valid_ch, self.test_env)
        state_mod.save_state(state_mod.default_state(), self.test_env)
        ide_scan_dir = os.path.join(self.gemini_dir, "antigravity-ide", "brain", "not-cli-scan")
        ide_scan_tx = os.path.join(ide_scan_dir, ".system_generated", "logs", "transcript.jsonl")
        self._write_transcript_at(
            ide_scan_tx,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "ide work"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", ide_scan_dir, modified_ts=now - 1200.0, step_count=2)

        load_log = os.path.join(self.temp_dir, "n01_loads.jsonl")
        prompt_log = os.path.join(self.temp_dir, "n01_prompts.jsonl")
        env_scan = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=ide_scan_tx,
            STUB_LOAD_LOG=load_log,
            STUB_PROMPT_LOG=prompt_log,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        scan.run_scan(environ=env_scan, plugin_root=self.plugin_dir, now_fn=lambda: now)
        loads = _read_json_lines(load_log)
        prompts = _read_json_lines(prompt_log)
        if loads or prompts:
            failures.append(
                f"N1.3 scan against absolute IDE conversation_id must do 0 loads & 0 prompts, got loads={len(loads)}, prompts={len(prompts)}"
            )

        self.assertEqual(failures, [], "R3 N1 failures:\n" + "\n".join(failures))

    def test_r3_n02_per_candidate_fresh_version_check_no_batch_cache(self) -> None:
        now = 1_800_200_000.0
        failures: list[str] = []

        # --- Sub-case 1: CLI 2-candidate scan, agy --version changes 1.5.30 -> 2.0.0 after 1st send ---
        ver_file = os.path.join(self.temp_dir, "n02_cli_ver.txt")
        with open(ver_file, "w", encoding="utf-8") as vf:
            vf.write("1.5.30\n")

        env_setup = self.make_env(STUB_VER_FILE=ver_file)
        self._enable_channel_via_admin("antigravity-cli", env=env_setup, m1_cid="cid-n02-cli-m1")
        state_mod.save_state(state_mod.default_state(), env_setup)

        cid1, cid2 = "cid-n02-cli-1", "cid-n02-cli-2"
        tx1 = self._write_transcript(
            "antigravity-cli",
            cid1,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "c1"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        tx2 = self._write_transcript(
            "antigravity-cli",
            cid2,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "c2"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid1, modified_ts=now - 1200.0)
        self._upsert_sqlite_row("antigravity-cli", cid2, modified_ts=now - 1200.0)

        prompt_log_cli = os.path.join(self.temp_dir, "n02_cli_prompts.jsonl")
        env_cli = self.make_env(
            STUB_VER_FILE=ver_file,
            STUB_VER_AFTER_FIRST_PROMPT="2.0.0",
            STUB_TX_MAP=json.dumps({cid1: tx1, cid2: tx2}),
            STUB_PROMPT_LOG=prompt_log_cli,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        scan.run_scan(environ=env_cli, plugin_root=self.plugin_dir, now_fn=lambda: now)

        cli_prompts = _read_json_lines(prompt_log_cli)
        if len(cli_prompts) != 1:
            failures.append(f"N2.cli: expected exactly 1 prompt (2nd blocked on version mismatch), got {len(cli_prompts)}")
        else:
            sent_cid = str((cli_prompts[0].get("params") or {}).get("sessionId") or "")
            other_cid = cid2 if sent_cid == cid1 else cid1
            st_cli = state_mod.load_state(env_cli)
            rec_first = st_cli.get("compacted", {}).get(state_mod.make_compacted_key("antigravity-cli", sent_cid), {})
            rec_second = st_cli.get("compacted", {}).get(state_mod.make_compacted_key("antigravity-cli", other_cid), {})
            if rec_first.get("status") != "ok":
                failures.append(f"N2.cli: 1st candidate ({sent_cid}) must succeed as ok, got {rec_first!r}")
            if rec_second.get("status") != "pending_manual" or rec_second.get("detail") != "agy_version_mismatch":
                failures.append(
                    f"N2.cli: 2nd candidate ({other_cid}) must be downgraded to pending_manual/agy_version_mismatch, got {rec_second!r}"
                )

        # --- Sub-case 2: Desktop antigravity 2-candidate scan, lsVersion changes 1.0.0.0 -> 2.0.0.0 after 1st send ---
        # Remove CLI db so this scan exclusively exercises desktop store candidates
        cli_db = os.path.join(self.gemini_dir, "antigravity-cli", "conversation_summaries.db")
        if os.path.isfile(cli_db):
            os.unlink(cli_db)

        app_root = os.path.join(self.localappdata, "Programs", "Antigravity")
        bin_dir = os.path.join(app_root, "resources", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        with open(os.path.join(app_root, "Antigravity.exe"), "wb") as f:
            f.write(b"MZ_FAKE_APP_EXE")
        with open(os.path.join(bin_dir, "language_server.exe"), "wb") as f:
            f.write(b"MZ_FAKE_LS_EXE")

        with open(ver_file, "w", encoding="utf-8") as vf:
            vf.write("1.5.30\n")
        ls_ver_file = os.path.join(self.temp_dir, "n02_ls_ver.txt")
        with open(ls_ver_file, "w", encoding="utf-8") as lvf:
            lvf.write("1.0.0.0\n")

        def fake_read_pe_version(exe_path: str) -> str | None:
            if not exe_path or not os.path.isfile(exe_path):
                return None
            base = os.path.basename(exe_path).lower()
            if base == "antigravity.exe":
                return "1.0.0.0"
            if base == "language_server.exe":
                with open(ls_ver_file, "r", encoding="utf-8") as lvf:
                    return lvf.read().strip()
            return None

        with mock.patch.object(discover, "read_pe_file_version", side_effect=fake_read_pe_version):
            self._enable_channel_via_admin("antigravity", env=env_setup, m1_cid="cid-n02-desk-m1")
            state_mod.save_state(state_mod.default_state(), env_setup)

            dc1, dc2 = "cid-n02-desk-1", "cid-n02-desk-2"
            dtx1 = self._write_transcript(
                "antigravity",
                dc1,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "d1"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
                ],
            )
            dtx2 = self._write_transcript(
                "antigravity",
                dc2,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "d2"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
                ],
            )
            self._upsert_sqlite_row("antigravity", dc1, modified_ts=now - 1200.0)
            self._upsert_sqlite_row("antigravity", dc2, modified_ts=now - 1200.0)

            prompt_log_desk = os.path.join(self.temp_dir, "n02_desk_prompts.jsonl")
            env_desk = self.make_env(
                STUB_VER_FILE=ver_file,
                STUB_LS_VER_FILE=ls_ver_file,
                STUB_LS_VER_AFTER_FIRST_PROMPT="2.0.0.0",
                STUB_TX_MAP=json.dumps({dc1: dtx1, dc2: dtx2}),
                STUB_PROMPT_LOG=prompt_log_desk,
                AGC_IDLE_MIN_SEC="900",
                AGC_IDLE_TOKENS="150000",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            scan.run_scan(environ=env_desk, plugin_root=self.plugin_dir, now_fn=lambda: now)

            desk_prompts = _read_json_lines(prompt_log_desk)
            if len(desk_prompts) != 1:
                failures.append(
                    f"N2.desktop: expected exactly 1 prompt (2nd blocked on lsVersion mismatch), got {len(desk_prompts)}"
                )
            else:
                sent_d = str((desk_prompts[0].get("params") or {}).get("sessionId") or "")
                other_d = dc2 if sent_d == dc1 else dc1
                st_desk = state_mod.load_state(env_desk)
                rec_d1 = st_desk.get("compacted", {}).get(state_mod.make_compacted_key("antigravity", sent_d), {})
                rec_d2 = st_desk.get("compacted", {}).get(state_mod.make_compacted_key("antigravity", other_d), {})
                if rec_d1.get("status") != "ok":
                    failures.append(f"N2.desktop: 1st candidate ({sent_d}) must succeed as ok, got {rec_d1!r}")
                if rec_d2.get("status") != "pending_manual" or rec_d2.get("detail") != "ls_version_mismatch":
                    failures.append(
                        f"N2.desktop: 2nd candidate ({other_d}) must be downgraded to pending_manual/ls_version_mismatch, got {rec_d2!r}"
                    )

        self.assertEqual(failures, [], "R3 N2 failures:\n" + "\n".join(failures))

    def test_r3_n03_inflight_missing_step_or_identity_is_corruption(self) -> None:
        now = 1_800_300_000.0
        st_path = state_mod.state_file_path(self.test_env)
        failures: list[str] = []

        variants: list[tuple[str, dict]] = [
            (
                "missing_baselineLastStepIndex",
                {
                    "cid": "cid-n03-missing-step",
                    "appDir": "antigravity-cli",
                    "channel": "acp",
                    "baselineFileSize": 120,
                    "tokensBefore": 210000,
                    "phase": "prompt_sent",
                    "startedAt": now - 30.0,
                },
            ),
            (
                "missing_cid",
                {
                    "appDir": "antigravity-cli",
                    "channel": "acp",
                    "baselineLastStepIndex": 3,
                    "baselineFileSize": 120,
                    "tokensBefore": 210000,
                    "phase": "prompt_sent",
                    "startedAt": now - 30.0,
                },
            ),
            (
                "missing_appDir",
                {
                    "cid": "cid-n03-missing-appdir",
                    "channel": "acp",
                    "baselineLastStepIndex": 3,
                    "baselineFileSize": 120,
                    "tokensBefore": 210000,
                    "phase": "prompt_sent",
                    "startedAt": now - 30.0,
                },
            ),
            (
                "empty_appDir",
                {
                    "cid": "cid-n03-empty-appdir",
                    "appDir": "",
                    "channel": "acp",
                    "baselineLastStepIndex": 3,
                    "baselineFileSize": 120,
                    "tokensBefore": 210000,
                    "phase": "prompt_sent",
                    "startedAt": now - 30.0,
                },
            ),
            (
                "missing_startedAt",
                {
                    "cid": "cid-n03-missing-started",
                    "appDir": "antigravity-cli",
                    "channel": "acp",
                    "baselineLastStepIndex": 3,
                    "baselineFileSize": 120,
                    "tokensBefore": 210000,
                    "phase": "prompt_sent",
                },
            ),
            (
                "null_startedAt",
                {
                    "cid": "cid-n03-null-started",
                    "appDir": "antigravity-cli",
                    "channel": "acp",
                    "baselineLastStepIndex": 3,
                    "baselineFileSize": 120,
                    "tokensBefore": 210000,
                    "phase": "prompt_sent",
                    "startedAt": None,
                },
            ),
        ]

        for idx, (label, bad_inf) in enumerate(variants):
            self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid=f"cid-n03-m1-{idx}")
            cid = str(bad_inf.get("cid") or f"cid-n03-fallback-{idx}")
            tx = self._write_transcript(
                "antigravity-cli",
                cid,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                    {"step_index": 2, "type": "USER_INPUT", "content": "t2"},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
                ],
            )
            self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=now - 1200.0, step_count=4)

            corrupt_state = {
                "version": 2,
                "compacted": {},
                "dedup": {},
                "inFlight": copy.deepcopy(bad_inf),
                "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
            }
            with open(st_path, "w", encoding="utf-8") as sf:
                json.dump(corrupt_state, sf)

            # 1. load_state MUST raise StateCorruptError
            raised_load = False
            try:
                state_mod.load_state(self.test_env)
            except state_mod.StateCorruptError:
                raised_load = True
            if not raised_load:
                failures.append(f"{label}: load_state() failed to raise StateCorruptError")

            # 2. Direct recover_stale_in_flight MUST treat malformed inFlight as StateCorruptError (never fill step 0!)
            raised_rec = False
            in_mem = copy.deepcopy(corrupt_state)
            try:
                channels.recover_stale_in_flight(in_mem, self.test_env, now=now)
            except state_mod.StateCorruptError:
                raised_rec = True
            if not raised_rec:
                key = state_mod.make_compacted_key(str(bad_inf.get("appDir") or ""), str(bad_inf.get("cid") or ""))
                wrote_step = in_mem.get("compacted", {}).get(key, {}).get("lastStepIndex")
                failures.append(
                    f"{label}: recover_stale_in_flight() did not raise StateCorruptError (wrote lastStepIndex={wrote_step!r})"
                )

            # Restore corrupt state.json in case recover_stale_in_flight mutated it on broken code
            with open(st_path, "w", encoding="utf-8") as sf:
                json.dump(corrupt_state, sf)

            # 3. scan.run_scan MUST treat as corruption: 0 prompts, channel disabled in channels.json
            plog = os.path.join(self.temp_dir, f"n03_{label}.jsonl")
            env_scan = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx,
                STUB_PROMPT_LOG=plog,
                AGC_IDLE_MIN_SEC="900",
                AGC_IDLE_TOKENS="150000",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            scan.run_scan(environ=env_scan, plugin_root=self.plugin_dir, now_fn=lambda: now)
            if _read_json_lines(plog):
                failures.append(f"{label}: scan sent prompt despite corrupt inFlight")
            ch_after = state_mod.load_channels(env_scan)
            if ch_after.get("channels", {}).get("antigravity-cli", {}).get("enabled") is not False:
                failures.append(f"{label}: scan did not disable channel in channels.json: {ch_after!r}")

            # 4. For missing_baselineLastStepIndex: admin resolve MUST refuse (state remains corrupt, not step 0)
            if label == "missing_baselineLastStepIndex":
                rc_res, out_res, _ = self._run_admin(
                    ["resolve", "--cid", cid, "--app-dir", "antigravity-cli"],
                    env_scan,
                )
                if rc_res == 0 or out_res.get("ok") is True:
                    failures.append(
                        f"{label}: admin resolve succeeded (fabricated step 0 instead of rejecting corrupt state): {out_res!r}"
                    )

        self.assertEqual(failures, [], "R3 N3 failures:\n" + "\n".join(failures))

    def test_r3_n08_attempted_records_require_finite_attempted_at(self) -> None:
        now = 1_800_800_000.0
        st_path = state_mod.state_file_path(self.test_env)
        failures: list[str] = []

        corrupt_cases: list[tuple[str, callable]] = [
            (
                "compacted_missing_attemptedAt",
                lambda key: {
                    "version": 2,
                    "compacted": {
                        key: {
                            "lastStepIndex": 2,
                            "tokensBefore": 200000,
                            "channel": "acp",
                            "status": "ok",
                            "detail": "checkpoint_verified",
                        }
                    },
                    "dedup": {},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "compacted_null_attemptedAt",
                lambda key: {
                    "version": 2,
                    "compacted": {
                        key: {
                            "lastStepIndex": 2,
                            "attemptedAt": None,
                            "tokensBefore": 200000,
                            "channel": "acp",
                            "status": "ok",
                            "detail": "checkpoint_verified",
                        }
                    },
                    "dedup": {},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "dedup_missing_attemptedAt",
                lambda key: {
                    "version": 2,
                    "compacted": {},
                    "dedup": {
                        key: {
                            "status": "ok",
                            "lastStepIndex": 2,
                            "maxCompletedStepIndex": 2,
                            "completedSteps": [2],
                        }
                    },
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "dedup_null_attemptedAt",
                lambda key: {
                    "version": 2,
                    "compacted": {},
                    "dedup": {
                        key: {
                            "status": "ok",
                            "lastStepIndex": 2,
                            "maxCompletedStepIndex": 2,
                            "completedSteps": [2],
                            "attemptedAt": None,
                        }
                    },
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
        ]

        for idx, (label, builder) in enumerate(corrupt_cases):
            self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid=f"cid-n08-m1-{idx}")
            cid = f"cid-n08-{label}"
            key = state_mod.make_compacted_key("antigravity-cli", cid)
            tx = self._write_transcript(
                "antigravity-cli",
                cid,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                    {"step_index": 2, "type": "USER_INPUT", "content": "t2"},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
                ],
            )
            self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=now - 1200.0, step_count=4)

            corrupt_state = builder(key)
            with open(st_path, "w", encoding="utf-8") as sf:
                json.dump(corrupt_state, sf)

            # 1. load_state MUST raise StateCorruptError
            raised = False
            try:
                state_mod.load_state(self.test_env)
            except state_mod.StateCorruptError:
                raised = True
            if not raised:
                failures.append(f"{label}: load_state() failed to raise StateCorruptError")

            # 2. Direct cooldown check 10s later for step 3 MUST block (never return False!)
            blocked, reason = channels.is_dedup_or_cooldown_blocked(
                corrupt_state, "antigravity-cli", cid, 3, now=now + 10.0, cooldown_sec=1800.0
            )
            if not blocked:
                failures.append(
                    f"{label}: is_dedup_or_cooldown_blocked bypassed cooldown at +10s for step 3: ({blocked}, {reason!r})"
                )

            # 3. scan.run_scan 10s later MUST send 0 prompts & disable channel in channels.json
            plog = os.path.join(self.temp_dir, f"n08_{label}.jsonl")
            env_scan = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx,
                STUB_PROMPT_LOG=plog,
                AGC_IDLE_MIN_SEC="900",
                AGC_IDLE_TOKENS="150000",
                AGC_COOLDOWN_SEC="1800",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            scan.run_scan(environ=env_scan, plugin_root=self.plugin_dir, now_fn=lambda: now + 10.0)
            if _read_json_lines(plog):
                failures.append(f"{label}: scan bypassed cooldown and sent step 3 at +10s!")
            ch_after = state_mod.load_channels(env_scan)
            if ch_after.get("channels", {}).get("antigravity-cli", {}).get("enabled") is not False:
                failures.append(f"{label}: corrupt state did not disable channel in channels.json: {ch_after!r}")

        # 4. Non-regression: pending_manual first-enable semantics remain intact (not cooldown-blocked!)
        cli_db = os.path.join(self.gemini_dir, "antigravity-cli", "conversation_summaries.db")
        if os.path.isfile(cli_db):
            os.unlink(cli_db)
        state_mod.save_channels(state_mod.default_channels(), self.test_env)
        state_mod.save_state(state_mod.default_state(), self.test_env)

        cid_pm = "cid-n08-pending-manual"
        tx_pm = self._write_transcript(
            "antigravity-cli",
            cid_pm,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "pm"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid_pm, modified_ts=now - 1200.0)
        plog_pm = os.path.join(self.temp_dir, "n08_pm.jsonl")
        env_pm = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_pm,
            STUB_PROMPT_LOG=plog_pm,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_COOLDOWN_SEC="1800",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        scan.run_scan(environ=env_pm, plugin_root=self.plugin_dir, now_fn=lambda: now)
        st_pm = state_mod.load_state(env_pm)
        pm_key = state_mod.make_compacted_key("antigravity-cli", cid_pm)
        if st_pm.get("compacted", {}).get(pm_key, {}).get("status") != "pending_manual":
            failures.append(f"pending_manual non-regression: expected pending_manual record, got {st_pm!r}")
        if _read_json_lines(plog_pm):
            failures.append("pending_manual non-regression: sent prompt before channel enabled")

        # Enable channel and run scan just 10s later -> MUST send immediately without cooldown block!
        self._enable_channel_via_admin("antigravity-cli", env=env_pm, m1_cid="cid-n08-pm-enable")
        scan.run_scan(environ=env_pm, plugin_root=self.plugin_dir, now_fn=lambda: now + 10.0)
        pm_prompts = _read_json_lines(plog_pm)
        if len(pm_prompts) != 1:
            failures.append(
                f"pending_manual non-regression: after first enable (+10s), expected 1 prompt, got {len(pm_prompts)}"
            )

        self.assertEqual(failures, [], "R3 N8 failures:\n" + "\n".join(failures))

    def test_r3_n09_cooldown_based_on_actual_send_or_completion_clock(self) -> None:
        self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-n09-m1")
        state_mod.save_state(state_mod.default_state(), self.test_env)

        cid = "cid-n09-clock"
        key = state_mod.make_compacted_key("antigravity-cli", cid)
        tx = self._write_transcript(
            "antigravity-cli",
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "turn 1"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        # Idle 1200s at t=2000000
        self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=2_000_000.0 - 1200.0, step_count=2)

        prompt_log = os.path.join(self.temp_dir, "n09_prompts.jsonl")
        env = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx,
            STUB_PROMPT_LOG=prompt_log,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_COOLDOWN_SEC="1800",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )

        clock = {"t": 2_000_000.0}
        orig_session_load = channels.AcpClient.session_load
        load_calls = {"n": 0}

        def slow_session_load(self_client, session_cid: str, cwd: str, deadline: float):
            load_calls["n"] += 1
            res = orig_session_load(self_client, session_cid, cwd, deadline)
            if load_calls["n"] == 1:
                # Simulate session/load taking 12s -> actual prompt sent at 2000012
                clock["t"] = 2_000_012.0
            return res

        failures: list[str] = []

        # Round 1: transaction starts at 2000000, prompt actually sent at 2000012
        with mock.patch.object(channels.AcpClient, "session_load", autospec=True, side_effect=slow_session_load):
            scan.run_scan(environ=env, plugin_root=self.plugin_dir, now_fn=lambda: clock["t"])

        prompts_r1 = _read_json_lines(prompt_log)
        self.assertEqual(len(prompts_r1), 1, f"Precondition: round 1 must send 1 prompt, got {len(prompts_r1)}")
        st_r1 = state_mod.load_state(env)
        rec_c = st_r1.get("compacted", {}).get(key, {})
        rec_d = st_r1.get("dedup", {}).get(key, {})
        att_c = rec_c.get("attemptedAt")
        att_d = rec_d.get("attemptedAt")
        if not isinstance(att_c, (int, float)) or att_c < 2_000_012.0:
            failures.append(f"compacted.attemptedAt must be >= 2000012 (actual send/completion), got {att_c!r}")
        if not isinstance(att_d, (int, float)) or att_d < 2_000_012.0:
            failures.append(f"dedup.attemptedAt must be >= 2000012 (actual send/completion), got {att_d!r}")

        # Prepare next turn (step 4 USER_INPUT + step 5 PLANNER_RESPONSE DONE, idle > 900s at 2001801)
        self._append_transcript(
            tx,
            [
                {"step_index": 4, "type": "USER_INPUT", "content": "turn 2"},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 220000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=2_000_500.0, step_count=6)

        # Round 2 at 2001801 (1789s < 1800s since actual send 2000012) -> MUST be cooldown-blocked (0 new sends)
        clock["t"] = 2_001_801.0
        scan.run_scan(environ=env, plugin_root=self.plugin_dir, now_fn=lambda: clock["t"])
        prompts_r2 = _read_json_lines(prompt_log)
        if len(prompts_r2) != 1:
            failures.append(
                f"At t=2001801 (1789s < 1800s after actual send 2000012), expected 0 new prompts (total 1), got {len(prompts_r2)}"
            )

        # Round 3 at 2001813 (1801s >= 1800s since actual send 2000012) -> MUST be allowed (total 2 sends)
        clock["t"] = 2_001_813.0
        scan.run_scan(environ=env, plugin_root=self.plugin_dir, now_fn=lambda: clock["t"])
        prompts_r3 = _read_json_lines(prompt_log)
        if len(prompts_r3) != 2:
            failures.append(
                f"At t=2001813 (>= 1800s after actual send 2000012), expected 2nd prompt (total 2), got {len(prompts_r3)}"
            )

        self.assertEqual(failures, [], "R3 N9 failures:\n" + "\n".join(failures))

    def test_r3_n10_final_send_gate_after_prompt_sent_persist_before_write(self) -> None:
        now = 1_801_000_000.0
        ch = self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-n10-m1")
        st = state_mod.default_state()
        state_mod.save_state(st, self.test_env)

        cid = "cid-n10-race"
        key = state_mod.make_compacted_key("antigravity-cli", cid)
        tx_path = self._write_transcript(
            "antigravity-cli",
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                {"step_index": 2, "type": "USER_INPUT", "content": "t2"},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=now - 1200.0, step_count=4)
        base_size = os.path.getsize(tx_path)
        base_sha = store.compute_file_prefix_sha256(tx_path, base_size)
        self.assertIsNotNone(base_sha)

        prompt_log = os.path.join(self.temp_dir, "n10_prompts.jsonl")
        env = self.make_env(
            PLUGIN_ROOT=self.plugin_dir,
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_path,
            STUB_PROMPT_LOG=prompt_log,
            AGC_COMPACT_TIMEOUT_SEC="5.0",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="0.5",
        )

        # Spy on live stdin.write of the spawned ACP client process
        stdin_writes: list[bytes] = []
        orig_start = channels.AcpClient.start

        class _SpyStdin:
            def __init__(self, inner) -> None:
                self._inner = inner

            def write(self, data: bytes) -> int:
                stdin_writes.append(bytes(data))
                return self._inner.write(data)

            def flush(self) -> None:
                self._inner.flush()

            def close(self) -> None:
                self._inner.close()

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

        def wrapped_start(self_client) -> None:
            orig_start(self_client)
            if self_client._proc is not None and self_client._proc.stdin is not None:
                self_client._proc.stdin = _SpyStdin(self_client._proc.stdin)  # type: ignore[assignment]

        # Simulate blocking persist(inFlight.phase="prompt_sent") race: append step 4 USER_INPUT before persist returns
        race_fired = {"done": False}

        def racing_persist(state_obj: dict, env_arg: dict[str, str] | None = None, **kwargs) -> None:
            state_mod.save_state(state_obj, env_arg, **kwargs)
            inf = state_obj.get("inFlight")
            if not race_fired["done"] and isinstance(inf, dict) and inf.get("phase") == "prompt_sent":
                race_fired["done"] = True
                self._append_transcript(
                    tx_path,
                    [
                        {
                            "step_index": 4,
                            "type": "USER_INPUT",
                            "content": "user continued during prompt_sent persist",
                        }
                    ],
                )

        with mock.patch.object(channels.AcpClient, "start", autospec=True, side_effect=wrapped_start):
            res = channels._execute_compaction_transaction(
                state=st,
                channels_data=ch,
                app_dir="antigravity-cli",
                store_channel="acp",
                cid=cid,
                cwd=self.workspace_dir,
                transcript_path=tx_path,
                baseline_step_index=3,
                baseline_file_size=base_size,
                baseline_prefix_sha256=base_sha,
                tokens=210000,
                environ=env,
                now=now,
                save_state_fn=racing_persist,
            )

        self.assertTrue(race_fired["done"], "Test precondition: persist(phase='prompt_sent') race hook must fire")

        failures: list[str] = []
        prompt_stdin_writes = [w for w in stdin_writes if b'"session/prompt"' in w]
        if len(prompt_stdin_writes) != 0:
            failures.append(
                f"final_send_gate must abort BEFORE writing session/prompt to stdin; observed {len(prompt_stdin_writes)} stdin write(s)"
            )
        prompt_calls = _read_json_lines(prompt_log)
        if len(prompt_calls) != 0:
            failures.append(f"stub must receive 0 session/prompt calls, observed {len(prompt_calls)}")
        if res.status != "skipped":
            failures.append(f"provably-unsent abort must return status='skipped', got {res!r}")
        if st.get("inFlight") is not None:
            failures.append(f"in-memory state.inFlight must be cleanly rolled back to None, got {st.get('inFlight')!r}")
        st_disk = state_mod.load_state(env)
        if st_disk.get("inFlight") is not None:
            failures.append(f"persisted state.inFlight must be cleanly rolled back to None, got {st_disk.get('inFlight')!r}")
        if st_disk.get("channelHealth", {}).get("acp", {}).get("disabled") is not False:
            failures.append(
                f"provably-unsent abort must NOT disable ACP channel, got {st_disk.get('channelHealth')!r}"
            )
        if st_disk.get("compacted", {}).get(key, {}).get("status") == "unresolved":
            failures.append(
                f"provably-unsent abort must NOT mark conversation unresolved, got {st_disk.get('compacted', {}).get(key)!r}"
            )

        self.assertEqual(failures, [], "R3 N10 failures:\n" + "\n".join(failures))

    def test_r3_adversarial_compact_final_send_gate_and_boundaries(self) -> None:
        now = 1_802_000_000.0
        failures: list[str] = []

        # 1. N1 realpath escape (simulated directory junction from antigravity-cli\brain\junc -> antigravity-ide\brain\not-cli)
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        ide_tx = os.path.join(
            self.gemini_dir, "antigravity-ide", "brain", "not-cli", ".system_generated", "logs", "transcript.jsonl"
        )
        junc_tx = store.transcript_path_for(cli_sr, "cid-junc-escape")
        orig_realpath = os.path.realpath

        def fake_realpath(p: str) -> str:
            if os.path.normcase(os.path.abspath(p)) == os.path.normcase(os.path.abspath(junc_tx)):
                return ide_tx
            return orig_realpath(p)

        with mock.patch("os.path.realpath", side_effect=fake_realpath):
            ok_j, reason_j = store.is_transcript_within_store(cli_sr, "cid-junc-escape", junc_tx)
        if ok_j:
            failures.append(f"N1 realpath junction escape was accepted ({reason_j!r})")

        # 2. N1 admin resolve rejects invalid cid and admin status ignores evil SQLite row safely
        rc_bad_res, out_bad_res, _ = self._run_admin(["resolve", "--cid", r"..\outside"], self.test_env)
        if rc_bad_res == 0 or out_bad_res.get("ok") is True:
            failures.append(f"N1 admin resolve accepted traversal cid: rc={rc_bad_res}, out={out_bad_res!r}")

        # 3. N2 + N10: version changes DURING session/load -> pre_write_gate aborts with 0 stdin bytes, pending_manual, inFlight=None
        ver_file = os.path.join(self.temp_dir, "adv_ver.txt")
        with open(ver_file, "w", encoding="utf-8") as vf:
            vf.write("1.5.30\n")
        env_v = self.make_env(STUB_VER_FILE=ver_file)
        self._enable_channel_via_admin("antigravity-cli", env=env_v, m1_cid="cid-adv-m1")
        state_mod.save_state(state_mod.default_state(), env_v)

        cid_mid = "cid-adv-mid-ver"
        tx_mid = self._write_transcript(
            "antigravity-cli",
            cid_mid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "u"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid_mid, modified_ts=now - 1200.0)
        plog_mid = os.path.join(self.temp_dir, "adv_mid_prompts.jsonl")
        env_mid = self.make_env(
            STUB_VER_FILE=ver_file,
            STUB_VER_ON_LOAD="2.0.0",
            STUB_TX_PATH=tx_mid,
            STUB_PROMPT_LOG=plog_mid,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        scan.run_scan(environ=env_mid, plugin_root=self.plugin_dir, now_fn=lambda: now)
        st_mid = state_mod.load_state(env_mid)
        rec_mid = st_mid.get("compacted", {}).get(state_mod.make_compacted_key("antigravity-cli", cid_mid), {})
        if _read_json_lines(plog_mid):
            failures.append("N2+N10 mid-load version flip sent session/prompt")
        if st_mid.get("inFlight") is not None:
            failures.append(f"N2+N10 mid-load version flip left stale inFlight={st_mid.get('inFlight')!r}")
        if st_mid.get("channelHealth", {}).get("acp", {}).get("disabled") is not False:
            failures.append("N2+N10 mid-load version flip wrongly disabled ACP channel")
        if rec_mid.get("status") != "pending_manual" or rec_mid.get("detail") != "agy_version_mismatch":
            failures.append(f"N2+N10 mid-load version flip expected pending_manual/agy_version_mismatch, got {rec_mid!r}")

        # 4. N10 in worker.run_job: SQLite status flips to RUNNING and Stop-job TTL expires during persist("prompt_sent")
        with open(ver_file, "w", encoding="utf-8") as vf:
            vf.write("1.5.30\n")
        orig_save = state_mod.save_state

        for race_label in ("sqlite_running", "ttl_expired"):
            cid_w = f"cid-adv-worker-{race_label}"
            tx_w = self._write_transcript(
                "antigravity-cli",
                cid_w,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "u"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
                ],
            )
            db_path = self._upsert_sqlite_row("antigravity-cli", cid_w, modified_ts=now - 60.0)
            state_mod.save_state(state_mod.default_state(), env_v)
            sz_w = os.path.getsize(tx_w)
            sha_w = store.compute_file_prefix_sha256(tx_w, sz_w)
            jp_w = os.path.join(state_mod.jobs_dir_path(env_v), f"{cid_w}-1.json")
            state_mod.atomic_write_json(
                jp_w,
                {
                    "cid": cid_w,
                    "storeRoot": cli_sr,
                    "appDir": "antigravity-cli",
                    "transcriptPath": tx_w,
                    "lastStepIndex": 1,
                    "fileSize": sz_w,
                    "prefixSha256": sha_w,
                    "stopTs": now - 5.0,
                    "tokens": 450000,
                    "pluginRoot": self.plugin_dir,
                },
                environ=env_v,
            )
            plog_w = os.path.join(self.temp_dir, f"adv_{race_label}_prompts.jsonl")
            env_w = self.make_env(
                STUB_VER_FILE=ver_file,
                STUB_TX_PATH=tx_w,
                STUB_PROMPT_LOG=plog_w,
                AGC_STOP_DELAY_SEC="0",
                AGC_JOB_TTL_SEC="600",
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            clk = {"t": now}
            fired = {"done": False}

            def _race_save(st_obj, env_a=None, _lbl=race_label, _db=db_path, _cid=cid_w, _clk=clk, _f=fired, **kw):
                orig_save(st_obj, env_a, **kw)
                inf = st_obj.get("inFlight")
                if not _f["done"] and isinstance(inf, dict) and inf.get("phase") == "prompt_sent":
                    _f["done"] = True
                    if _lbl == "sqlite_running":
                        with contextlib.closing(sqlite3.connect(_db)) as conn:
                            conn.execute(
                                "UPDATE conversation_summaries SET status = 'CASCADE_RUN_STATUS_RUNNING' WHERE conversation_id = ?",
                                (_cid,),
                            )
                            conn.commit()
                    elif _lbl == "ttl_expired":
                        _clk["t"] = now + 700.0

            with mock.patch.object(state_mod, "save_state", side_effect=_race_save):
                worker.run_job(jp_w, environ=env_w, now_fn=lambda: clk["t"], sleep_fn=lambda _: None)

            st_w = state_mod.load_state(env_w)
            if not fired["done"]:
                failures.append(f"N10 worker {race_label}: race hook did not fire")
            if _read_json_lines(plog_w):
                failures.append(f"N10 worker {race_label}: sent prompt despite pre_write_gate violation")
            if st_w.get("inFlight") is not None:
                failures.append(f"N10 worker {race_label}: left stale inFlight={st_w.get('inFlight')!r}")
            if st_w.get("channelHealth", {}).get("acp", {}).get("disabled") is not False:
                failures.append(f"N10 worker {race_label}: wrongly disabled ACP channel")

        # 5. N3 & N8 extended corruption schema checks (non-positive timestamps, invalid phase, error/resolved missing attemptedAt)
        st_path = state_mod.state_file_path(self.test_env)
        ext_key = state_mod.make_compacted_key("antigravity-cli", "cid-adv-schema")
        bad_states = [
            (
                "inFlight_bad_phase",
                {
                    "version": 2,
                    "compacted": {},
                    "dedup": {},
                    "inFlight": {
                        "cid": "cid-adv-schema",
                        "appDir": "antigravity-cli",
                        "channel": "acp",
                        "baselineLastStepIndex": 1,
                        "phase": "bogus_phase",
                        "startedAt": now,
                    },
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "inFlight_zero_startedAt",
                {
                    "version": 2,
                    "compacted": {},
                    "dedup": {},
                    "inFlight": {
                        "cid": "cid-adv-schema",
                        "appDir": "antigravity-cli",
                        "channel": "acp",
                        "baselineLastStepIndex": 1,
                        "phase": "prompt_sent",
                        "startedAt": 0,
                    },
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "compacted_error_missing_attemptedAt",
                {
                    "version": 2,
                    "compacted": {ext_key: {"lastStepIndex": 1, "status": "error"}},
                    "dedup": {},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "compacted_resolved_zero_attemptedAt",
                {
                    "version": 2,
                    "compacted": {ext_key: {"lastStepIndex": 1, "status": "resolved", "attemptedAt": 0}},
                    "dedup": {},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "dedup_unresolved_negative_attemptedAt",
                {
                    "version": 2,
                    "compacted": {},
                    "dedup": {ext_key: {"lastStepIndex": 1, "status": "unresolved", "attemptedAt": -10.0}},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
        ]
        for label, payload in bad_states:
            with open(st_path, "w", encoding="utf-8") as sf:
                json.dump(payload, sf)
            raised = False
            try:
                state_mod.load_state(self.test_env)
            except state_mod.StateCorruptError:
                raised = True
            if not raised:
                failures.append(f"schema {label}: load_state did not raise StateCorruptError")

        self.assertEqual(failures, [], "R3 adversarial compact failures:\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
