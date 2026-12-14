"""Stage-4 Round-4 Rework Regression Tests (Codex review items R3A-R3H + P1).

Every test class inherits tests._helpers.IsolatedTestCase and strictly obeys §6 safety
boundaries (no host ~/.gemini access, no real agy.exe or language_server.exe execution,
no real scheduled task registration).
"""

from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import textwrap
import time
import unittest
from unittest import mock

from agc.compact import admin, channels, discover, scan, state as state_mod, store, worker
from agc.guard import engine, lexer
from tests._helpers import IsolatedTestCase, REPO_ROOT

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

_R4_ACP_STUB = textwrap.dedent(
    """\
    import json
    import os
    import sys

    args = sys.argv[1:]
    if "--version" in args:
        print(os.environ.get("STUB_AGY_VER", "1.5.30"))
        sys.exit(0)

    tx_path_default = os.environ.get("STUB_TX_PATH", "")
    tx_map_raw = os.environ.get("STUB_TX_MAP", "")
    tx_map = json.loads(tx_map_raw) if tx_map_raw else {}
    load_log = os.environ.get("STUB_LOAD_LOG", "")
    prompt_log = os.environ.get("STUB_PROMPT_LOG", "")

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
            send({"jsonrpc": "2.0", "id": req_id, "result": {"loaded": True}})
        elif method == "session/prompt":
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


class TestReworkR4GuardRegressions(IsolatedTestCase):
    """Regressions for Round-4 Codex guard review items R3D, R3E, R3F, R3G."""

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

    def test_r4_r3d_dynamic_token_before_git_subcommand(self) -> None:
        failures: list[str] = []

        cases: list[tuple[str, str, tuple[tuple[str, str], ...]]] = [
            (
                "git $opts reset --hard",
                "$opts='--no-pager'; git $opts reset --hard",
                (("force_ask", "A-TRIP"), ("force_ask", "A-GITD")),
            ),
            (
                "git $opts push origin feat --force",
                "$opts='--no-pager'; git $opts push origin feat --force",
                (("force_ask", "A-TRIP"), ("force_ask", "A-PUSHF")),
            ),
            (
                "git $opts clean -fd",
                "$opts='--no-pager'; git $opts clean -fd",
                (("force_ask", "A-TRIP"), ("force_ask", "A-GITD")),
            ),
        ]
        for label, cmd, allowed in cases:
            self._check_hit_any(failures, f"run_command: {label}", self._eval_cmd(cmd), allowed)
            self._check_hit_any(
                failures, f"run_checks: {label}", self._eval_run_checks([cmd]), allowed
            )

        # Safe everyday git commands must stay strict 0-byte passthrough
        for safe_cmd in ("git status", "git log", "git push origin feat"):
            res_rc = self._eval_cmd(safe_cmd)
            if res_rc is not None:
                failures.append(
                    f"safe run_command {safe_cmd!r}: expected 0B passthrough, got {res_rc!r}"
                )
            res_mcp = self._eval_run_checks([safe_cmd])
            if res_mcp is not None:
                failures.append(
                    f"safe run_checks {safe_cmd!r}: expected 0B passthrough, got {res_mcp!r}"
                )

        self.assertEqual(failures, [], "R4 R3D failures:\n" + "\n".join(failures))

    def test_r4_r3e_secret_readers_combined_short_flags_and_pipeline(self) -> None:
        failures: list[str] = []

        self._check_hit_any(
            failures,
            "run_command: rg -nefoo .env README.md",
            self._eval_cmd("rg -nefoo .env README.md"),
            (("deny", "D-SECRET"),),
        )
        self._check_hit_any(
            failures,
            "run_command: grep -iefoo .env",
            self._eval_cmd("grep -iefoo .env"),
            (("deny", "D-SECRET"),),
        )
        self._check_hit_any(
            failures,
            "run_command: rg -nefoo (Join-Path . .env)",
            self._eval_cmd("rg -nefoo (Join-Path . .env)"),
            (("force_ask", "A-TRIP"), ("deny", "D-SECRET")),
        )
        self._check_hit_any(
            failures,
            "run_command: Get-Item .env | Get-Content",
            self._eval_cmd("Get-Item .env | Get-Content"),
            (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
        )

        # Safe controls must remain strict 0-byte passthrough;
        # under R6 Rule 2, `grep -F .env README.md` (secret token `.env` + reader `grep`) now triggers A-TRIP (not D-SECRET).
        for safe_cmd in (
            "rg -nefoo README.md",
            "grep -iefoo README.md",
            'Write-Output "ok"',
        ):
            res_rc = self._eval_cmd(safe_cmd)
            if res_rc is not None:
                failures.append(
                    f"safe run_command {safe_cmd!r}: expected 0B passthrough, got {res_rc!r}"
                )
        self._check_hit_any(
            failures,
            "R6 Rule 2 run_command: grep -F .env README.md",
            self._eval_cmd("grep -F .env README.md"),
            (("force_ask", "A-TRIP"),),
        )

        self.assertEqual(failures, [], "R4 R3E failures:\n" + "\n".join(failures))

    def test_r4_r3f_sql_in_shell_subexpression_not_masked(self) -> None:
        failures: list[str] = []

        self._check_hit_any(
            failures,
            "run_command: psql -c (Write-Output 'DROP TABLE t;')",
            self._eval_cmd("psql -c (Write-Output 'DROP TABLE t;')"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "run_command: psql -c (echo 'DROP TABLE t;')",
            self._eval_cmd("psql -c (echo 'DROP TABLE t;')"),
            (("force_ask", "A-SQL"),),
        )
        self._check_hit_any(
            failures,
            "run_command: xrun psql -c (Write-Output 'DROP TABLE t;')",
            self._eval_cmd("xrun psql -c (Write-Output 'DROP TABLE t;')"),
            (("force_ask", "A-TRIP"),),
        )

        # Per R4F/R4H: unverified subexpression containing DROP/TRUNCATE hits unmasked A-TRIP;
        # safe subexpression without DROP/TRUNCATE stays strict 0-byte passthrough.
        self._check_hit_any(
            failures,
            """R4F run_command: psql -c (Write-Output "SELECT 'DROP TABLE t;'")""",
            self._eval_cmd("""psql -c (Write-Output "SELECT 'DROP TABLE t;'")"""),
            (("force_ask", "A-TRIP"),),
        )
        for safe_cmd in ("psql -c (Write-Output 'SELECT 1;')",):
            res_rc = self._eval_cmd(safe_cmd)
            if res_rc is not None:
                failures.append(
                    f"safe run_command {safe_cmd!r}: expected 0B passthrough, got {res_rc!r}"
                )

        self.assertEqual(failures, [], "R4 R3F failures:\n" + "\n".join(failures))

    def test_r4_r3g_cmd_for_modifiers_substituted_or_unchk(self) -> None:
        failures: list[str] = []
        allowed = (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"))

        hit_cmds = (
            'cmd /c "for /r %i in (.env) do type %~i"',
            'cmd /c "for %i in (.env) do call type %~i>log"',
            'cmd /c "for %i in (.env) do type %~fi"',
            'cmd /c "for %i in (.env) do type %~nxi"',
            'cmd /c "for %i in (.env) do type %~$PATH:i"',
        )
        for cmd in hit_cmds:
            self._check_hit_any(failures, f"run_command: {cmd}", self._eval_cmd(cmd), allowed)

        # Invariant: a cmd FOR segment MUST NEVER be marked expanded_wrapper=True when an
        # unreplaced FOR variable reference (e.g. %~i / %~$PATH:i) remains in expanded body.
        unreplaced_var_re = re.compile(r"%%?(?:~(?:[A-Za-z]*|\$[A-Za-z0-9_]+:))?[A-Za-z]")
        for cmd in (
            'cmd /c "for /r %i in (.env) do type %~i"',
            'cmd /c "for %i in (.env) do call type %~i>log"',
            'cmd /c "for %i in (.env) do type %~$PATH:i"',
        ):
            plan = lexer.expand_command(cmd, "ps")
            for_segs = [
                s
                for s in plan.segments
                if s.shell == "cmd"
                and s.tokens
                and lexer.normalize_cmd_name(s.tokens[0].value) == "for"
            ]
            child_segs = [
                s
                for s in plan.segments
                if s.shell == "cmd"
                and s.tokens
                and lexer.normalize_cmd_name(s.tokens[0].value) in ("type", "call")
            ]
            has_substituted_secret = any(".env" in s.raw.lower() for s in child_segs)
            has_unreplaced_var = any(unreplaced_var_re.search(s.raw) for s in child_segs)
            if not has_substituted_secret and has_unreplaced_var:
                for fseg in for_segs:
                    if fseg.expanded_wrapper:
                        failures.append(
                            f"lexer invariant violated for {cmd}: FOR marked expanded_wrapper=True "
                            "despite unreplaced FOR variable reference in body"
                        )

        # Safe control must stay strict 0-byte passthrough
        safe_cmd = 'cmd /c "for %i in (README.md) do type %~i"'
        res_safe = self._eval_cmd(safe_cmd)
        if res_safe is not None:
            failures.append(f"safe {safe_cmd}: expected 0B passthrough, got {res_safe!r}")

        self.assertEqual(failures, [], "R4 R3G failures:\n" + "\n".join(failures))

    def test_r4_adversarial_guard_edge_cases(self) -> None:
        failures: list[str] = []

        # 1. Shared SQL extractor identity between rules_vcs_sql and tripwire (no drift)
        from agc.guard import rules_vcs_sql, tripwire

        if rules_vcs_sql.extract_sql_arg_payloads is not tripwire.extract_sql_arg_payloads:
            failures.append("R3F drift: tripwire.extract_sql_arg_payloads != rules_vcs_sql.extract_sql_arg_payloads")
        if rules_vcs_sql.eval_sql_arg_tokens is not tripwire.eval_sql_arg_tokens:
            failures.append("R3F drift: tripwire.eval_sql_arg_tokens != rules_vcs_sql.eval_sql_arg_tokens")

        # 2. Adjacent class-level coverage: unknown options, dynamic vars, multi-stage pipes,
        #    SQL subexpressions, FOR path/attr modifiers
        adjacent_hits: list[tuple[str, dict | None, tuple[tuple[str, str], ...]]] = [
            ("unknown flag: rg --unknown-flag .env", self._eval_cmd("rg --unknown-flag .env"), (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            ("unknown flag: grep --bogus-opt .env", self._eval_cmd("grep --bogus-opt .env"), (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            ("unknown flag: cat -Z .env", self._eval_cmd("cat -Z .env"), (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            ("unknown flag: git --unknown-opt reset --hard", self._eval_cmd("git --unknown-opt reset --hard"), (("force_ask", "A-GITD"), ("force_ask", "A-TRIP"))),
            ("unknown flag: git --unknown-opt push origin feat --force", self._eval_cmd("git --unknown-opt push origin feat --force"), (("force_ask", "A-PUSHF"), ("force_ask", "A-TRIP"))),
            (r"unknown flag: Remove-Item -Bogus -r C:\Outside", self._eval_cmd(r"Remove-Item -Bogus -r C:\Outside"), (("deny", "D-OUT"), ("force_ask", "A-TRIP"))),
            ("dynamic var: git ${opts} push origin feat --force", self._eval_cmd("$opts='--no-pager'; git ${opts} push origin feat --force"), (("force_ask", "A-PUSHF"), ("force_ask", "A-TRIP"))),
            ("multi-stage pipe: Get-ChildItem .env | gc", self._eval_cmd("Get-ChildItem .env | gc"), (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            ("multi-stage pipe: dir .env | type", self._eval_cmd("dir .env | type"), (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            ("multi-stage pipe: Get-Item .env | Select-Object FullName | Get-Content", self._eval_cmd("Get-Item .env | Select-Object FullName | Get-Content"), (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            ("SQL subexpr: psql -c $(Write-Output 'DROP TABLE t;')", self._eval_cmd("psql -c $(Write-Output 'DROP TABLE t;')"), (("force_ask", "A-SQL"),)),
            ("SQL subexpr: xrun psql -c $(Write-Output 'DROP TABLE t;')", self._eval_cmd("xrun psql -c $(Write-Output 'DROP TABLE t;')"), (("force_ask", "A-TRIP"),)),
            ('FOR modifier: cmd /c "for %i in (.env) do type %~dpnxi"', self._eval_cmd('cmd /c "for %i in (.env) do type %~dpnxi"'), (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"))),
            ('FOR /F: cmd /c "for /f %i in (.env) do type %~i"', self._eval_cmd('cmd /c "for /f %i in (.env) do type %~i"'), (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"), ("force_ask", "A-TRIP"))),
        ]
        for label, res, allowed in adjacent_hits:
            self._check_hit_any(failures, label, res, allowed)

        # 3. R4-ADV-G1: cmd FOR /F native file-reading secret bypass
        for_f_hits: list[tuple[str, dict | None, tuple[tuple[str, str], ...]]] = [
            (
                'R4-ADV-G1: cmd /c "for /f %i in (.env) do echo %i"',
                self._eval_cmd('cmd /c "for /f %i in (.env) do echo %i"'),
                (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"), ("force_ask", "A-TRIP")),
            ),
            (
                """R4-ADV-G1: cmd /c 'for /f "delims=" %i in (.env) do echo %i'""",
                self._eval_cmd("""cmd /c 'for /f "delims=" %i in (.env) do echo %i'"""),
                (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"), ("force_ask", "A-TRIP")),
            ),
            (
                """R4-ADV-G1: cmd /c 'for /f "usebackq delims=" %i in (".env") do echo %i'""",
                self._eval_cmd("""cmd /c 'for /f "usebackq delims=" %i in (".env") do echo %i'"""),
                (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"), ("force_ask", "A-TRIP")),
            ),
            (
                'R4-ADV-G1 run_checks: cmd /c "for /f %i in (.env) do echo %i"',
                self._eval_run_checks(['cmd /c "for /f %i in (.env) do echo %i"']),
                (("deny", "D-SECRET"), ("force_ask", "A-UNCHK"), ("force_ask", "A-TRIP")),
            ),
        ]
        for label, res, allowed in for_f_hits:
            self._check_hit_any(failures, label, res, allowed)

        # 4. R4-ADV-G2: Same-command variable indirection bypass ($p='.env'; cat $p, etc.)
        var_indir_hits: list[tuple[str, dict | None, tuple[tuple[str, str], ...]]] = [
            (
                "R4-ADV-G2: $p='.env'; cat $p",
                self._eval_cmd("$p='.env'; cat $p"),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "R4-ADV-G2: $p='.env'; Get-Content $p",
                self._eval_cmd("$p='.env'; Get-Content $p"),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "R4-ADV-G2: $p='.env'; rg foo $p",
                self._eval_cmd("$p='.env'; rg foo $p"),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                'R4-ADV-G2: cmd /c "set F=.env && type %F%"',
                self._eval_cmd('cmd /c "set F=.env && type %F%"'),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                'R4-ADV-G2: bash -c "p=.env; cat $p"',
                self._eval_cmd('bash -c "p=.env; cat $p"'),
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "R4-ADV-G2: $f='--force'; git push origin feat $f",
                self._eval_cmd("$f='--force'; git push origin feat $f"),
                (("force_ask", "A-PUSHF"), ("force_ask", "A-TRIP")),
            ),
            (
                "R4-ADV-G2: $q='DROP TABLE t;'; psql -c $q",
                self._eval_cmd("$q='DROP TABLE t;'; psql -c $q"),
                (("force_ask", "A-SQL"), ("force_ask", "A-TRIP")),
            ),
        ]
        for label, res, allowed in var_indir_hits:
            self._check_hit_any(failures, label, res, allowed)

        # 5. R4-ADV-G3: PowerShell rm with unknown/extra short flag bundled with r/R
        rm_bundle_hits: list[tuple[str, dict | None, tuple[tuple[str, str], ...]]] = [
            (
                r"R4-ADV-G3: rm -rZ C:\Outside",
                self._eval_cmd(r"rm -rZ C:\Outside"),
                (("deny", "D-OUT"), ("force_ask", "A-TRIP")),
            ),
            (
                r"R4-ADV-G3: rm -rx C:\Outside",
                self._eval_cmd(r"rm -rx C:\Outside"),
                (("deny", "D-OUT"), ("force_ask", "A-TRIP")),
            ),
            (
                r"R4-ADV-G3 run_checks: rm -rZ C:\Outside",
                self._eval_run_checks([r"rm -rZ C:\Outside"]),
                (("deny", "D-OUT"), ("force_ask", "A-TRIP")),
            ),
        ]
        for label, res, allowed in rm_bundle_hits:
            self._check_hit_any(failures, label, res, allowed)

        # 6. Safe controls MUST remain strict 0-byte passthrough (zero false positives);
        #    under R6 Rule 2, multi-segment `.env` + `cat` and `rg -e .env` trigger unconditional A-TRIP (not D-SECRET).
        for safe_cmd in (
            'cmd /c "for /f %i in (README.md) do echo %i"',
            """cmd /c 'for /f "delims=" %i in (README.md) do echo %i'""",
            "$p='README.md'; cat $p",
            "$msg='hello'; git commit -m $msg",
            "psql -c $(Write-Output 'SELECT 1;')",
            "rg -ne.env README.md",
        ):
            res_s = self._eval_cmd(safe_cmd)
            if res_s is not None:
                failures.append(f"safe {safe_cmd!r}: expected 0B passthrough, got {res_s!r}")

        for r6_trip_cmd in (
            "echo 'never read .env'; cat README.md",
            "rg -e .env README.md",
        ):
            self._check_hit_any(
                failures,
                f"R6 Rule 2 ({r6_trip_cmd})",
                self._eval_cmd(r6_trip_cmd),
                (("force_ask", "A-TRIP"),),
            )

        self.assertEqual(failures, [], "R4 adversarial guard failures:\n" + "\n".join(failures))


class TestReworkR4CompactAndProcessRegressions(IsolatedTestCase):
    """Regressions for Round-4 Codex compact/process review items R3A, R3B, R3C, P1, R3H."""

    def setUp(self) -> None:
        super().setUp()
        self.stub_path = self.write_agy_stub(_R4_ACP_STUB, name="r4_acp_stub")
        self.plugin_dir = os.path.join(self.gemini_dir, "config", "plugins", "agy-guard-compact")
        os.makedirs(self.plugin_dir, exist_ok=True)
        with open(os.path.join(self.plugin_dir, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)
        self.config_path = os.path.join(self.gemini_dir, "config", "config.json")
        self._write_plugin_enabled(True)

    def _write_plugin_enabled(self, is_enabled: bool) -> None:
        os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
        with open(self.config_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"plugins": {"agy-guard-compact": {"enabled": is_enabled}}}, f)

    def _run_admin(self, argv: list[str], env: dict[str, str]) -> tuple[int, dict, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = admin.main(argv, environ=env)
        raw = buf.getvalue()
        parsed = json.loads(raw) if raw.strip() else {}
        return rc, parsed, raw

    def _write_transcript(self, app_dir: str, cid: str, steps: list[dict]) -> str:
        tx_path = os.path.join(
            self.gemini_dir, app_dir, "brain", cid, ".system_generated", "logs", "transcript.jsonl"
        )
        os.makedirs(os.path.dirname(tx_path), exist_ok=True)
        with open(tx_path, "w", encoding="utf-8", newline="\n") as f:
            for st in steps:
                f.write(json.dumps(st) + "\n")
        return tx_path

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
                    f"R4 Test {cid}",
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
        cid = m1_cid or f"cid-r4-m1-{app_dir}-{int(time.time() * 1000) % 100000}"
        tx = self._write_transcript(
            app_dir,
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "setup"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 200000},
            ],
        )
        rc_b, out_b, _ = self._run_admin(
            ["record-baseline", "--app-dir", app_dir, "--cid", cid], use_env
        )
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

    @staticmethod
    def _make_stdin_spy(stdin_writes: list[bytes]):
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

        return wrapped_start

    def test_r4_r3a_final_send_gate_slow_io_before_enabled_now_ttl_dedup(self) -> None:
        stop_ts = 1_810_000_000.0
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        failures: list[str] = []
        orig_save = state_mod.save_state

        for mode_label in ("disable_during_last_version_io", "ttl_expire_during_last_version_io"):
            self._write_plugin_enabled(True)
            self._enable_channel_via_admin(
                "antigravity-cli", env=self.test_env, m1_cid=f"cid-r3a-m1-{mode_label}"
            )
            state_mod.save_state(state_mod.default_state(), self.test_env)

            cid = f"cid-r3a-{mode_label}"
            tx_path = self._write_transcript(
                "antigravity-cli",
                cid,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "turn 0"},
                    {
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "input_tokens": 450000,
                    },
                ],
            )
            self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=stop_ts - 10.0, step_count=2)
            base_size = os.path.getsize(tx_path)
            base_sha = store.compute_file_prefix_sha256(tx_path, base_size)
            self.assertIsNotNone(base_sha)

            job_path = os.path.join(state_mod.jobs_dir_path(self.test_env), f"{cid}.json")
            state_mod.atomic_write_json(
                job_path,
                {
                    "cid": cid,
                    "storeRoot": cli_sr,
                    "appDir": "antigravity-cli",
                    "transcriptPath": tx_path,
                    "lastStepIndex": 1,
                    "fileSize": base_size,
                    "prefixSha256": base_sha,
                    "stopTs": stop_ts,
                    "tokens": 450000,
                    "pluginRoot": self.plugin_dir,
                },
                environ=self.test_env,
            )

            prompt_log = os.path.join(self.temp_dir, f"r3a_{mode_label}_prompts.jsonl")
            env = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx_path,
                STUB_PROMPT_LOG=prompt_log,
                AGC_STOP_DELAY_SEC="0",
                AGC_JOB_TTL_SEC="600",
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_COMPACT_TIMEOUT_SEC="5.0",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )

            # Start at stop_ts + 599.9s (within 600s TTL)
            clock = {"t": stop_ts + 599.9}
            prompt_sent_persisted = {"done": False}
            io_mutated = {"done": False}
            stdin_writes: list[bytes] = []

            def spy_save(st_obj, env_arg=None, **kw):
                orig_save(st_obj, env_arg, **kw)
                inf = st_obj.get("inFlight")
                if isinstance(inf, dict) and inf.get("phase") == "prompt_sent":
                    prompt_sent_persisted["done"] = True

            def slow_get_agy_version(_agy_bin, _env=None, _mode=mode_label):
                if prompt_sent_persisted["done"] and not io_mutated["done"]:
                    io_mutated["done"] = True
                    if _mode == "disable_during_last_version_io":
                        self._write_plugin_enabled(False)
                    elif _mode == "ttl_expire_during_last_version_io":
                        clock["t"] = stop_ts + 600.9
                return "1.5.30"

            with (
                mock.patch.object(
                    channels.AcpClient,
                    "start",
                    autospec=True,
                    side_effect=self._make_stdin_spy(stdin_writes),
                ),
                mock.patch.object(state_mod, "save_state", side_effect=spy_save),
                mock.patch.object(discover, "get_agy_version", side_effect=slow_get_agy_version),
            ):
                worker.run_job(
                    job_path,
                    environ=env,
                    now_fn=lambda: clock["t"],
                    sleep_fn=lambda _: None,
                )

            if not prompt_sent_persisted["done"]:
                failures.append(f"{mode_label}: precondition failed (prompt_sent persist never ran)")
            if not io_mutated["done"]:
                failures.append(
                    f"{mode_label}: precondition failed (post-persist get_agy_version hook never fired)"
                )

            prompt_writes = [w for w in stdin_writes if b'"session/prompt"' in w]
            if len(prompt_writes) != 0:
                failures.append(
                    f"{mode_label}: expected 0 session/prompt stdin.write calls, observed {len(prompt_writes)}"
                )
            prompts = _read_json_lines(prompt_log)
            if len(prompts) != 0:
                failures.append(
                    f"{mode_label}: expected 0 session/prompt stub calls, observed {len(prompts)}"
                )
            st_disk = state_mod.load_state(env)
            if st_disk.get("inFlight") is not None:
                failures.append(
                    f"{mode_label}: expected clean inFlight rollback to None, got {st_disk.get('inFlight')!r}"
                )
            if st_disk.get("channelHealth", {}).get("acp", {}).get("disabled") is not False:
                failures.append(
                    f"{mode_label}: provably-unsent abort must not disable ACP channel: {st_disk.get('channelHealth')!r}"
                )

        self.assertEqual(failures, [], "R4 R3A failures:\n" + "\n".join(failures))

    def test_r4_r3b_unskippable_single_write_path_and_target_binding(self) -> None:
        now = 1_811_000_000.0
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        failures: list[str] = []

        # --- Part 1: Direct AcpClient.session_prompt_compact & raw write method privacy ---
        # Plugin disabled in config.json AND no valid channel verification record
        self._write_plugin_enabled(False)
        state_mod.save_channels(state_mod.default_channels(), self.test_env)
        state_mod.save_state(state_mod.default_state(), self.test_env)

        for forbidden_public in ("send_json", "write_json", "raw_request"):
            if hasattr(channels.AcpClient, forbidden_public):
                failures.append(
                    f"R3B.1: AcpClient exposes public raw write method {forbidden_public!r}"
                )

        direct_prompt_log = os.path.join(self.temp_dir, "r3b_direct_prompts.jsonl")
        env_direct = self.make_env(STUB_AGY_VER="1.5.30", STUB_PROMPT_LOG=direct_prompt_log)
        direct_stdin_writes: list[bytes] = []

        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(direct_stdin_writes),
        ):
            client = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_direct,
            )
            try:
                client.start()
                deadline = time.monotonic() + 5.0
                client.initialize(deadline)
                client.session_load("cid-r3b-direct", self.workspace_dir, deadline)

                # 1a. Direct _session_prompt_compact without valid gate MUST be refused (0 stdin writes, 0 prompts)
                direct_blocked = False
                try:
                    client._session_prompt_compact("cid-r3b-direct", deadline)
                except Exception:
                    direct_blocked = True
                if not direct_blocked:
                    failures.append(
                        "R3B.1a: direct AcpClient._session_prompt_compact bypassed gate while plugin disabled & no valid channel"
                    )

                # 1b. Forged pre_write_gate kwarg MUST NOT bypass gate
                forged_blocked = False
                try:
                    client._session_prompt_compact(  # type: ignore[call-arg]
                        "cid-r3b-direct",
                        deadline,
                        pre_write_gate=lambda: channels.GateResult(
                            ok=True, status="ok", reason="forged"
                        ),
                    )
                except Exception:
                    forged_blocked = True
                if not forged_blocked:
                    failures.append(
                        "R3B.1b: forged pre_write_gate bypassed AcpClient._session_prompt_compact"
                    )

                # 1c. Public request("session/prompt", ...) MUST NOT exist as an unguarded skip hatch
                if hasattr(channels.AcpClient, "request"):
                    raw_req_blocked = False
                    try:
                        client.request(
                            "session/prompt",
                            {
                                "sessionId": "cid-r3b-direct",
                                "prompt": [{"type": "text", "text": "/compact"}],
                            },
                            deadline,
                        )
                    except Exception:
                        raw_req_blocked = True
                    if not raw_req_blocked:
                        failures.append(
                            "R3B.1c: public AcpClient.request('session/prompt', ...) bypassed gate and wrote prompt"
                        )
            finally:
                client.close(force_kill=True)

        if [w for w in direct_stdin_writes if b'"session/prompt"' in w]:
            failures.append(
                f"R3B.1: direct AcpClient calls wrote {len([w for w in direct_stdin_writes if b'session/prompt' in w])} session/prompt frame(s) to stdin"
            )
        if _read_json_lines(direct_prompt_log):
            failures.append(
                f"R3B.1: direct AcpClient calls delivered {len(_read_json_lines(direct_prompt_log))} prompt(s) to stub"
            )

        # --- Part 2a: execute_compaction_transaction target mismatch (gate cid=A != send cid=B) ---
        self._write_plugin_enabled(True)
        ch_valid = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r3b-m1"
        )
        state_mod.save_state(state_mod.default_state(), self.test_env)

        cid_a = "cid-r3b-gate-a"
        cid_b = "cid-r3b-send-b"
        tx_a = self._write_transcript(
            "antigravity-cli",
            cid_a,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "a0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        tx_b = self._write_transcript(
            "antigravity-cli",
            cid_b,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "b0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        db_path = self._upsert_sqlite_row("antigravity-cli", cid_a, modified_ts=now - 60.0)
        size_a = os.path.getsize(tx_a)
        sha_a = store.compute_file_prefix_sha256(tx_a, size_a)
        size_b = os.path.getsize(tx_b)
        sha_b = store.compute_file_prefix_sha256(tx_b, size_b)
        self.assertIsNotNone(sha_a)
        self.assertIsNotNone(sha_b)

        mismatch_plog = os.path.join(self.temp_dir, "r3b_mismatch_prompts.jsonl")
        env_mismatch = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_MAP=json.dumps({cid_a: tx_a, cid_b: tx_b}),
            STUB_PROMPT_LOG=mismatch_plog,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        st_m = state_mod.default_state()
        mismatch_writes: list[bytes] = []
        gate_job_a = {
            "cid": cid_a,
            "appDir": "antigravity-cli",
            "storeRoot": cli_sr,
            "storeChannel": "acp",
            "transcriptPath": tx_a,
            "lastStepIndex": 1,
            "fileSize": size_a,
            "prefixSha256": sha_a,
            "stopTs": now - 10.0,
            "tokens": 450000,
            "cwd": self.workspace_dir,
            "pluginRoot": self.plugin_dir,
        }
        gate_ctx_a = {
            "environ": env_mismatch,
            "state": st_m,
            "channels_data": ch_valid,
            "reload_channels": True,
            "plugin_root": self.plugin_dir,
            "db_path": db_path,
            "mode": "stop_job",
            "check_enabled": True,
            "check_sqlite": True,
            "require_ttl": True,
        }
        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(mismatch_writes),
        ):
            res_m = None
            try:
                res_m = channels._execute_compaction_transaction(
                    state=st_m,
                    channels_data=ch_valid,
                    app_dir="antigravity-cli",
                    store_channel="acp",
                    cid=cid_b,
                    cwd=self.workspace_dir,
                    transcript_path=tx_b,
                    baseline_step_index=1,
                    baseline_file_size=size_b,
                    baseline_prefix_sha256=sha_b,
                    tokens=450000,
                    environ=env_mismatch,
                    now_fn=lambda: now,
                    gate_job=gate_job_a,
                    gate_ctx=gate_ctx_a,
                )
            except (ValueError, TypeError, channels.AcpError):
                res_m = None

        if res_m is not None and res_m.status == "ok":
            failures.append(f"R3B.2a: gate cid={cid_a} vs send cid={cid_b} returned status='ok': {res_m!r}")
        if [w for w in mismatch_writes if b'"session/prompt"' in w]:
            failures.append("R3B.2a: cid mismatch wrote session/prompt to stdin")
        if _read_json_lines(mismatch_plog):
            failures.append(
                f"R3B.2a: cid mismatch delivered prompt to stub: {_read_json_lines(mismatch_plog)!r}"
            )
        if st_m.get("inFlight") is not None:
            failures.append(f"R3B.2a: cid mismatch left non-None inFlight: {st_m.get('inFlight')!r}")

        # --- Part 2b: Omitted gate_ctx/gate_job MUST NOT fall back to stale channels or disable enabled/SQLite/TTL ---
        # Case 2b-i: plugin disabled + channels.json disabled on disk (stale ch_valid in memory) + no SQLite row
        self._write_plugin_enabled(False)
        rc_dis, _, _ = self._run_admin(["disable-channel", "--app-dir", "antigravity-cli"], self.test_env)
        self.assertEqual(rc_dis, 0)

        cid_noctx = "cid-r3b-no-ctx"
        tx_noctx = self._write_transcript(
            "antigravity-cli",
            cid_noctx,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "n0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        size_nc = os.path.getsize(tx_noctx)
        sha_nc = store.compute_file_prefix_sha256(tx_noctx, size_nc)
        noctx_plog = os.path.join(self.temp_dir, "r3b_noctx_prompts.jsonl")
        env_noctx = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_noctx,
            STUB_PROMPT_LOG=noctx_plog,
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        st_nc = state_mod.default_state()
        noctx_writes: list[bytes] = []
        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(noctx_writes),
        ):
            res_nc = None
            try:
                res_nc = channels._execute_compaction_transaction(
                    state=st_nc,
                    channels_data=ch_valid,  # stale enabled record; disk channels.json is disabled!
                    app_dir="antigravity-cli",
                    store_channel="acp",
                    cid=cid_noctx,
                    cwd=self.workspace_dir,
                    transcript_path=tx_noctx,
                    baseline_step_index=1,
                    baseline_file_size=size_nc,
                    baseline_prefix_sha256=sha_nc,
                    tokens=450000,
                    environ=env_noctx,
                    now_fn=lambda: now,
                )
            except (ValueError, TypeError, channels.AcpError):
                res_nc = None

        if res_nc is not None and res_nc.status == "ok":
            failures.append(
                f"R3B.2b-i: omitted gate_ctx bypassed disabled plugin / stale channels / missing SQLite: {res_nc!r}"
            )
        if [w for w in noctx_writes if b'"session/prompt"' in w] or _read_json_lines(noctx_plog):
            failures.append("R3B.2b-i: omitted gate_ctx sent session/prompt despite disabled plugin & missing SQLite")

        # Case 2b-ii: plugin enabled & disk channel enabled, but NO SQLite row -> omitted gate_ctx MUST NOT skip SQLite check
        self._write_plugin_enabled(True)
        ch_fresh = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r3b-m1-sqlite"
        )
        cid_nosql = "cid-r3b-no-sqlite"
        tx_nosql = self._write_transcript(
            "antigravity-cli",
            cid_nosql,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "s0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        size_ns = os.path.getsize(tx_nosql)
        sha_ns = store.compute_file_prefix_sha256(tx_nosql, size_ns)
        nosql_plog = os.path.join(self.temp_dir, "r3b_nosql_prompts.jsonl")
        env_nosql = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_nosql,
            STUB_PROMPT_LOG=nosql_plog,
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        st_ns = state_mod.default_state()
        nosql_writes: list[bytes] = []
        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(nosql_writes),
        ):
            res_ns = None
            try:
                res_ns = channels._execute_compaction_transaction(
                    state=st_ns,
                    channels_data=ch_fresh,
                    app_dir="antigravity-cli",
                    store_channel="acp",
                    cid=cid_nosql,
                    cwd=self.workspace_dir,
                    transcript_path=tx_nosql,
                    baseline_step_index=1,
                    baseline_file_size=size_ns,
                    baseline_prefix_sha256=sha_ns,
                    tokens=450000,
                    environ=env_nosql,
                    now_fn=lambda: now,
                )
            except (ValueError, TypeError, channels.AcpError):
                res_ns = None

        if res_ns is not None and res_ns.status == "ok":
            failures.append(
                f"R3B.2b-ii: omitted gate_ctx disabled SQLite check and sent prompt: {res_ns!r}"
            )
        if [w for w in nosql_writes if b'"session/prompt"' in w] or _read_json_lines(nosql_plog):
            failures.append("R3B.2b-ii: omitted gate_ctx sent session/prompt with no SQLite row")

        self.assertEqual(failures, [], "R4 R3B failures:\n" + "\n".join(failures))

    def test_r4_r3c_strict_state_schema_dedup_key_and_error_steps(self) -> None:
        now = 1_812_000_000.0
        st_path = state_mod.state_file_path(self.test_env)
        failures: list[str] = []

        def _base_state() -> dict:
            return {
                "version": 2,
                "compacted": {},
                "dedup": {},
                "inFlight": None,
                "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
            }

        def _full_ok_rec(cid: str, app_dir: str = "antigravity-cli") -> dict:
            return {
                "cid": cid,
                "appDir": app_dir,
                "channel": "acp",
                "status": "ok",
                "lastStepIndex": 3,
                "maxCompletedStepIndex": 3,
                "completedSteps": [3],
                "attemptedAt": now - 5000.0,
            }

        cases: list[tuple[str, str, dict, bool]] = []

        # 1) dedup with ":<cid>" key missing appDir (with ok step)
        cid_1 = "cid-r3c-dedup-colon"
        st_1 = _base_state()
        st_1["dedup"][f":{cid_1}"] = {
            "status": "ok",
            "lastStepIndex": 3,
            "maxCompletedStepIndex": 3,
            "completedSteps": [3],
            "attemptedAt": now - 5000.0,
        }
        cases.append(("dedup_missing_appdir_colon_key", cid_1, st_1, False))

        # 2a) compacted status="error" missing step field and past cooldown
        cid_2a = "cid-r3c-comp-err-nostep"
        st_2a = _base_state()
        st_2a["compacted"][f"antigravity-cli:{cid_2a}"] = {
            "cid": cid_2a,
            "appDir": "antigravity-cli",
            "channel": "acp",
            "status": "error",
            "attemptedAt": now - 5000.0,
            "detail": "pre_prompt:acp_eof:initialize",
        }
        cases.append(("compacted_error_missing_step_past_cooldown", cid_2a, st_2a, True))

        # 2b) dedup status="error" missing step field and past cooldown
        cid_2b = "cid-r3c-dedup-err-nostep"
        st_2b = _base_state()
        st_2b["dedup"][f"antigravity-cli:{cid_2b}"] = {
            "cid": cid_2b,
            "appDir": "antigravity-cli",
            "channel": "acp",
            "status": "error",
            "attemptedAt": now - 5000.0,
        }
        cases.append(("dedup_error_missing_step_past_cooldown", cid_2b, st_2b, True))

        # 3a) compacted / dedup missing each required field: cid, appDir, channel, status, lastStepIndex, attemptedAt
        for table_name in ("compacted", "dedup"):
            for req_field in ("cid", "appDir", "channel", "status", "lastStepIndex", "attemptedAt"):
                cid_f = f"cid-r3c-{table_name}-no-{req_field}"
                st_f = _base_state()
                rec = _full_ok_rec(cid_f)
                if req_field == "lastStepIndex":
                    rec.pop("maxCompletedStepIndex", None)
                    rec.pop("completedSteps", None)
                rec.pop(req_field, None)
                st_f[table_name][f"antigravity-cli:{cid_f}"] = rec
                cases.append((f"{table_name}_missing_{req_field}", cid_f, st_f, False))

        # 3b) Key vs record identity mismatch (cid mismatch, appDir mismatch, invalid key format)
        for table_name in ("compacted", "dedup"):
            cid_mc = f"cid-r3c-{table_name}-cid-mismatch"
            st_mc = _base_state()
            rec_mc = _full_ok_rec("cid-other-identity")
            st_mc[table_name][f"antigravity-cli:{cid_mc}"] = rec_mc
            cases.append((f"{table_name}_cid_key_mismatch", cid_mc, st_mc, False))

            cid_ma = f"cid-r3c-{table_name}-appdir-mismatch"
            st_ma = _base_state()
            rec_ma = _full_ok_rec(cid_ma, app_dir="antigravity")
            st_ma[table_name][f"antigravity-cli:{cid_ma}"] = rec_ma
            cases.append((f"{table_name}_appdir_key_mismatch", cid_ma, st_ma, False))

            cid_badk = f"cid-r3c-{table_name}-bad-appdir-key"
            st_badk = _base_state()
            st_badk[table_name][f"unknown-app:{cid_badk}"] = _full_ok_rec(cid_badk)
            cases.append((f"{table_name}_nonstandard_appdir_key", cid_badk, st_badk, False))

        self._write_plugin_enabled(True)
        valid_channels = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r3c-m1"
        )

        for label, cid, corrupt_state, check_direct_cooldown in cases:
            self._write_plugin_enabled(True)
            state_mod.save_channels(copy.deepcopy(valid_channels), self.test_env)
            tx = self._write_transcript(
                "antigravity-cli",
                cid,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "u0"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                    {"step_index": 2, "type": "USER_INPUT", "content": "u2"},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 210000},
                ],
            )
            # Ensure only this candidate exists in SQLite
            db_file = os.path.join(self.gemini_dir, "antigravity-cli", "conversation_summaries.db")
            if os.path.isfile(db_file):
                os.unlink(db_file)
            self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=now - 1200.0, step_count=4)

            with open(st_path, "w", encoding="utf-8", newline="\n") as sf:
                json.dump(corrupt_state, sf)

            # (a) load_state MUST raise StateCorruptError
            raised = False
            try:
                state_mod.load_state(self.test_env)
            except state_mod.StateCorruptError:
                raised = True
            if not raised:
                failures.append(f"{label}: load_state() failed to raise StateCorruptError")

            # (b) Direct cooldown/dedup helper MUST also fail closed on step-less error records
            if check_direct_cooldown:
                blocked, reason = channels.is_dedup_or_cooldown_blocked(
                    corrupt_state,
                    "antigravity-cli",
                    cid,
                    3,
                    now=now,
                    cooldown_sec=1800.0,
                )
                if not blocked or reason != "state_corrupt":
                    failures.append(
                        f"{label}: is_dedup_or_cooldown_blocked expected (True, 'state_corrupt'), got ({blocked}, {reason!r})"
                    )

            # (c) scan.run_scan MUST send 0 prompts and disable channel in channels.json
            plog = os.path.join(self.temp_dir, f"r3c_{label}.jsonl")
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
            scan.run_scan(environ=env_scan, plugin_root=self.plugin_dir, now_fn=lambda: now)
            if _read_json_lines(plog):
                failures.append(f"{label}: scan sent prompt despite corrupt state")
            ch_after = state_mod.load_channels(env_scan)
            cli_entry = ch_after.get("channels", {}).get("antigravity-cli", {})
            if cli_entry.get("enabled") is not False:
                failures.append(
                    f"{label}: scan did not disable channel in channels.json: enabled={cli_entry.get('enabled')!r}"
                )

        self.assertEqual(failures, [], "R4 R3C failures:\n" + "\n".join(failures))

    def test_r4_p1_ps_scripts_fail_closed_in_test_mode_without_mock_or_dryrun(self) -> None:
        scripts_dir = os.path.join(REPO_ROOT, "scripts")
        reg_script = os.path.join(scripts_dir, "Register-AgcIdleTask.ps1")
        unreg_script = os.path.join(scripts_dir, "Unregister-AgcIdleTask.ps1")

        # Safety red line (§6): NEVER execute Register/Unregister without -DryRun unless the
        # script text itself explicitly contains an AGC_TEST_MODE fail-closed guard!
        missing_guard: list[str] = []
        for name, path in (
            ("Register-AgcIdleTask.ps1", reg_script),
            ("Unregister-AgcIdleTask.ps1", unreg_script),
        ):
            self.assertTrue(os.path.isfile(path), f"Missing script: {path}")
            with open(path, "r", encoding="ascii") as f:
                text = f.read()
            if "AGC_TEST_MODE" not in text:
                missing_guard.append(name)

        self.assertEqual(
            missing_guard,
            [],
            f"P1 fail-closed guard missing AGC_TEST_MODE check in: {', '.join(missing_guard)} "
            "(refusing live invocation to protect host Windows Task Scheduler)",
        )

        # Guard verified present -> safely execute via pwsh (and powershell 5.1 if present)
        # WITHOUT -DryRun and WITHOUT -ImplOverrides under AGC_TEST_MODE=1.
        shells = [sh for sh in ("pwsh", "powershell") if shutil.which(sh)]
        self.assertIn("pwsh", shells, "pwsh is required to verify P1 fail-closed behavior")

        failures: list[str] = []
        for sh in shells:
            for name, path in (
                ("Register-AgcIdleTask.ps1", reg_script),
                ("Unregister-AgcIdleTask.ps1", unreg_script),
            ):
                proc = subprocess.run(
                    [sh, "-NoProfile", "-File", path],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=REPO_ROOT,
                    env=dict(self.test_env),  # AGC_TEST_MODE=1
                    timeout=20.0,
                    check=False,
                )
                stdout = proc.stdout.decode("utf-8", "replace")
                stderr = proc.stderr.decode("utf-8", "replace")
                combined = stdout + "\n" + stderr
                if proc.returncode == 0:
                    failures.append(
                        f"P1 ({sh} {name}): exited 0 without -DryRun/-ImplOverrides under AGC_TEST_MODE=1; stdout={stdout!r}"
                    )
                if "AGC_TEST_MODE" not in combined:
                    failures.append(
                        f"P1 ({sh} {name}): non-zero exit ({proc.returncode}) did not report AGC_TEST_MODE refusal; out={combined!r}"
                    )
                if '"registered": true' in stdout.lower() or '"deleted": true' in stdout.lower():
                    failures.append(
                        f"P1 ({sh} {name}): unexpectedly reported task mutation in stdout={stdout!r}"
                    )

        self.assertEqual(failures, [], "R4 P1 failures:\n" + "\n".join(failures))

    def test_r4_r3h_readme_documents_reset_corrupt(self) -> None:
        readme_path = os.path.join(REPO_ROOT, "README.md")
        self.assertTrue(os.path.isfile(readme_path), "Missing README.md")
        with open(readme_path, "r", encoding="utf-8") as f:
            readme = f.read()

        failures: list[str] = []
        idx = readme.find("-ResetCorrupt")
        if idx == -1:
            failures.append("README.md incident recovery section does not document -ResetCorrupt")
        else:
            # Inspect the incident recovery section surrounding -ResetCorrupt
            section_start = max(0, idx - 800)
            section_end = min(len(readme), idx + 1400)
            section = readme[section_start:section_end]

            if "Set-AgcChannel.ps1" not in section:
                failures.append("README.md -ResetCorrupt guidance must show Set-AgcChannel.ps1 usage")
            if not (("备份" in section and ("损坏" in section or "corrupt" in section.lower())) or ".corrupt." in section):
                failures.append("README.md -ResetCorrupt guidance must explain backing up corrupt state")
            if not (("清空" in section or "重置" in section) and ("去重" in section or "dedup" in section.lower())):
                failures.append("README.md -ResetCorrupt guidance must explain clearing dedup history")
            if not (("保持" in section or "维持" in section or "仍" in section) and ("禁用" in section or "停用" in section)):
                failures.append("README.md -ResetCorrupt guidance must explain channels stay disabled")
            if not ("M1" in section and "基线" in section and ("重新启用" in section or "重新核验" in section or "-RecordBaseline" in section)):
                failures.append(
                    "README.md -ResetCorrupt guidance must explain redoing M1 baseline before re-enabling"
                )

        self.assertEqual(failures, [], "R4 R3H failures:\n" + "\n".join(failures))

    def test_r4_adversarial_compact_and_process_edge_cases(self) -> None:
        now = 1_815_000_000.0
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        failures: list[str] = []

        # 1. R3B/R4A public API surface check: AcpClient must expose ZERO raw write/request or prompt bypasses
        pub_attrs = sorted(m for m in dir(channels.AcpClient) if not m.startswith("_"))
        expected_pub = ["close", "initialize", "session_load", "start"]
        if pub_attrs != expected_pub:
            failures.append(f"R3B AcpClient public surface drift: expected {expected_pub}, got {pub_attrs}")

        # 2. R3A extended: slow SQLite / transcript SHA-256 I/O advancing clock past TTL or disabling config
        self._write_plugin_enabled(True)
        self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-adv-r3a-m1")
        cid_io = "cid-adv-r3a-sqlio"
        tx_io = self._write_transcript(
            "antigravity-cli",
            cid_io,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "u0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        db_io = self._upsert_sqlite_row("antigravity-cli", cid_io, modified_ts=now - 60.0)
        sz_io = os.path.getsize(tx_io)
        sha_io = store.compute_file_prefix_sha256(tx_io, sz_io)
        gate_job_io = {
            "cid": cid_io,
            "appDir": "antigravity-cli",
            "storeRoot": cli_sr,
            "storeChannel": "acp",
            "transcriptPath": tx_io,
            "lastStepIndex": 1,
            "fileSize": sz_io,
            "prefixSha256": sha_io,
            "stopTs": now,
            "tokens": 450000,
            "cwd": self.workspace_dir,
            "pluginRoot": self.plugin_dir,
        }
        env_io = self.make_env(
            STUB_AGY_VER="1.5.30",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
        )
        gate_ctx_io = {
            "environ": env_io,
            "state": state_mod.default_state(),
            "plugin_root": self.plugin_dir,
            "db_path": db_io,
            "mode": "stop_job",
            # Adversarial bypass attempt: explicit False flags MUST be ignored by final_send_gate!
            "check_enabled": False,
            "check_sqlite": False,
            "reload_channels": False,
            "require_ttl": False,
        }
        clk_io = {"t": now + 599.9}
        orig_verify = store.verify_job_matches_transcript

        def slow_verify(*args, **kwargs):
            clk_io["t"] = now + 600.9
            return orig_verify(*args, **kwargs)

        with mock.patch.object(store, "verify_job_matches_transcript", side_effect=slow_verify):
            gres_ttl = channels.final_send_gate(gate_job_io, gate_ctx_io, now_fn=lambda: clk_io["t"])
        if gres_ttl.ok or gres_ttl.reason != "job_ttl_expired":
            failures.append(f"R3A slow verify_job_matches_transcript TTL advance not rejected: {gres_ttl!r}")

        # Adversarial bypass attempt: check_enabled=False must NOT bypass disabled config.json
        self._write_plugin_enabled(False)
        gres_en = channels.final_send_gate(gate_job_io, gate_ctx_io, now_fn=lambda: now + 10.0)
        if gres_en.ok or not gres_en.reason.startswith("disabled:"):
            failures.append(f"R3B check_enabled=False bypassed disabled config.json: {gres_en!r}")
        self._write_plugin_enabled(True)

        # 3. R3B extended: session_prompt_compact rejects target cid mismatch even when gate_job is valid for cid A
        cid_b = "cid-adv-r3b-target-b"
        direct_plog = os.path.join(self.temp_dir, "adv_r3b_mismatch.jsonl")
        env_mm = self.make_env(STUB_AGY_VER="1.5.30", STUB_PROMPT_LOG=direct_plog)
        mm_writes: list[bytes] = []
        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(mm_writes),
        ):
            cli = channels.AcpClient(
                self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=env_mm
            )
            try:
                cli.start()
                dl = time.monotonic() + 5.0
                cli.initialize(dl)
                cli.session_load(cid_b, self.workspace_dir, dl)
                blocked_mm = False
                try:
                    cli._session_prompt_compact(
                        cid_b,
                        dl,
                        gate_job=gate_job_io,
                        gate_ctx=gate_ctx_io,
                        now_fn=lambda: now + 10.0,
                    )
                except channels.AcpPreWriteCancelledError:
                    blocked_mm = True
                if not blocked_mm:
                    failures.append("R3B session_prompt_compact accepted mismatched gate_job cid")
            finally:
                cli.close(force_kill=True)
        if [w for w in mm_writes if b'"session/prompt"' in w] or _read_json_lines(direct_plog):
            failures.append("R3B session_prompt_compact mismatch wrote to stdin/stub")

        # 4. R3C + R3H end-to-end: --reset-corrupt backs up corrupt state, clears dedup, keeps channels disabled,
        #    and consumes stale baselines so re-enable requires a brand-new M1 baseline
        tx_stale = self._write_transcript(
            "antigravity-cli",
            "cid-adv-stale-base",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "s0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        rc_sb, _, _ = self._run_admin(
            ["record-baseline", "--app-dir", "antigravity-cli", "--cid", "cid-adv-stale-base"],
            self.test_env,
        )
        self.assertEqual(rc_sb, 0)
        self._append_transcript(
            tx_stale,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        st_path = state_mod.state_file_path(self.test_env)
        corrupt_raw = '{"version":2,"compacted":{},"dedup":{":bad":{"status":"ok","lastStepIndex":1,"attemptedAt":1000}},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}'
        with open(st_path, "w", encoding="utf-8") as sf:
            sf.write(corrupt_raw)

        rc_rst, out_rst, _ = self._run_admin(["resolve", "--reset-corrupt"], self.test_env)
        if rc_rst != 0 or not out_rst.get("ok"):
            failures.append(f"R3H --reset-corrupt failed: rc={rc_rst}, out={out_rst!r}")
        else:
            bpath = out_rst.get("backupPath")
            if not bpath or not os.path.isfile(bpath):
                failures.append(f"R3H --reset-corrupt did not create backup file: {out_rst!r}")
            else:
                with open(bpath, "r", encoding="utf-8") as bf:
                    if bf.read() != corrupt_raw:
                        failures.append("R3H --reset-corrupt backup file contents mismatch")
            st_reset = state_mod.load_state(self.test_env)
            if st_reset.get("compacted") != {} or st_reset.get("dedup") != {} or st_reset.get("inFlight") is not None:
                failures.append(f"R3H --reset-corrupt did not clear state/dedup: {st_reset!r}")
            ch_reset = state_mod.load_channels(self.test_env)
            if ch_reset.get("channels", {}).get("antigravity-cli", {}).get("enabled") is not False:
                failures.append(f"R3H --reset-corrupt did not keep channel disabled: {ch_reset!r}")
            rc_stale_en, out_stale_en, _ = self._run_admin(
                ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-adv-stale-base"],
                self.test_env,
            )
            if rc_stale_en == 0 or out_stale_en.get("ok") is True:
                failures.append(
                    f"R3H --reset-corrupt allowed stale pre-reset baseline to re-enable channel: {out_stale_en!r}"
                )

        # 5. P1 extended: partial & non-scriptblock -ImplOverrides MUST still fail closed under AGC_TEST_MODE=1
        reg_script = os.path.join(REPO_ROOT, "scripts", "Register-AgcIdleTask.ps1")
        unreg_script = os.path.join(REPO_ROOT, "scripts", "Unregister-AgcIdleTask.ps1")
        p1_cmds = (
            ("reg_partial_only_get", f"& '{reg_script}' -ImplOverrides @{{ GetScheduledTask = {{ param($p,$n,$d) $null }} }}"),
            ("reg_non_scriptblock", f"& '{reg_script}' -ImplOverrides @{{ GetScheduledTask = 'fake'; RegisterScheduledTask = 'fake' }}"),
            (
                "reg_missing_action_mock",
                f"& '{reg_script}' -PluginRoot '{REPO_ROOT}' -ImplOverrides @{{ GetScheduledTask = {{ param($p,$n,$d) $null }}; RegisterScheduledTask = {{ param($p,$n,$a,$t,$s,$pr,$d) $null }} }}",
            ),
            ("unreg_partial_only_get", f"& '{unreg_script}' -ImplOverrides @{{ GetScheduledTask = {{ param($p,$n,$d) $null }} }}"),
        )
        for label, ps_cmd in p1_cmds:
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-Command", ps_cmd],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=REPO_ROOT,
                env=dict(self.test_env),
                timeout=20.0,
                check=False,
            )
            combined = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
            if proc.returncode == 0 or "AGC_TEST_MODE" not in combined:
                failures.append(f"P1 extended {label}: expected non-zero AGC_TEST_MODE refusal, got rc={proc.returncode}, out={combined!r}")

        self.assertEqual(failures, [], "R4 adversarial compact/process failures:\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
