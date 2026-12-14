"""Stage-4 Round-2 Rework Regression Tests (Codex review items F1-F15 + A-TRIP).

Every test class inherits tests._helpers.IsolatedTestCase and strictly obeys §6 safety
boundaries (no host ~/.gemini access, no real agy.exe or language_server.exe execution,
no real scheduled task registration).
"""

from __future__ import annotations

import ast
import contextlib
import copy
import ctypes
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import textwrap
import threading
import time
import unittest
from unittest import mock

from agc.compact import admin, channels, discover, scan, state as state_mod, store, worker
from agc.guard import engine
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

_R2_ACP_STUB = textwrap.dedent(
    """\
    import json
    import os
    import sys

    args = sys.argv[1:]
    if "--version" in args:
        print(os.environ.get("STUB_AGY_VER", "1.5.30"))
        sys.exit(0)

    mode = os.environ.get("STUB_MODE", "ok")
    tx_path = os.environ.get("STUB_TX_PATH", "")
    base_step = int(os.environ.get("STUB_BASE_STEP", "1"))
    prompt_log = os.environ.get("STUB_PROMPT_LOG", "")

    def send(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()

    def log_prompt(msg):
        if prompt_log:
            with open(prompt_log, "a", encoding="utf-8") as lf:
                lf.write(json.dumps(msg) + "\\n")

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        method = msg.get("method")
        req_id = msg.get("id")

        if method == "initialize":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1}})
        elif method == "session/load":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"loaded": True}})
        elif method == "session/prompt":
            log_prompt(msg)
            if mode == "delta_ooo_5_4" and tx_path:
                with open(tx_path, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps({"step_index": 5, "type": "USER_INPUT", "content": "/compact"})
                        + "\\n"
                    )
                    tf.write(
                        json.dumps({"step_index": 4, "type": "CHECKPOINT", "status": "DONE"})
                        + "\\n"
                    )
                    tf.flush()
            elif mode == "delta_dup_2_2" and tx_path:
                with open(tx_path, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "/compact"})
                        + "\\n"
                    )
                    tf.write(
                        json.dumps({"step_index": 2, "type": "CHECKPOINT", "status": "DONE"})
                        + "\\n"
                    )
                    tf.flush()
            elif tx_path:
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


def _read_lines_if_exists(path: str) -> list[str]:
    if not path or not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return f.read().splitlines()


class TestReworkR2GuardRegressions(IsolatedTestCase):
    """Regressions for Round-2 Codex review F1-F5, F12, F15, and A-TRIP fallback tripwire."""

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

    def _check_hit(
        self,
        failures: list[str],
        label: str,
        res: dict | None,
        expected_decision: str,
        expected_rule: str,
    ) -> None:
        if res is None:
            failures.append(f"{label}: expected {expected_decision}/{expected_rule}, got passthrough (0 bytes)")
            return
        if res.get("decision") != expected_decision or f"{expected_rule} cmd#" not in str(res.get("reason", "")):
            failures.append(f"{label}: expected {expected_decision}/{expected_rule}, got {res!r}")

    def test_r2_f01_ps_return_bg_ampersand_and_block_comment(self) -> None:
        failures: list[str] = []
        cases = [
            ("return gc .env", "deny", "D-SECRET"),
            ("return git reset --hard", "force_ask", "A-GITD"),
            (r"return ri -r ..\outside", "deny", "D-OUT"),
            ("git status & git reset --hard", "force_ask", "A-GITD"),
            ("<# pre #> gc .env", "deny", "D-SECRET"),
        ]
        for cmd, dec, rule in cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), dec, rule)

        self.assertEqual(failures, [], "R2 F1 failures:\n" + "\n".join(failures))

    def test_r2_f02_ps_unicode_quotes_dashes_and_nbsp(self) -> None:
        failures: list[str] = []
        hit_cases = [
            ("ri -r -fo \u2018C:\\Outside\u2019", "deny", "D-OUT"),
            ("gc \u201c.env\u201d", "deny", "D-SECRET"),
            ("ri \u2013Recurse C:\\Outside", "deny", "D-OUT"),
            ("gc\u00A0.env", "deny", "D-SECRET"),
        ]
        for cmd, dec, rule in hit_cases:
            self._check_hit(failures, repr(cmd), self._eval_cmd(cmd), dec, rule)

        # Ordinary string literals containing curly quotes / en-dash / NBSP must not cause false positives
        safe_cases = [
            "echo 'don\u2019t touch \u201c.env\u201d \u2013 literal'",
            'echo "note \u2018safe\u2019 \u2013 ok\u00A0text"',
            'git commit -m "fix \u2013 formatting"',
        ]
        for safe_cmd in safe_cases:
            res = self._eval_cmd(safe_cmd)
            if res is not None:
                failures.append(f"{safe_cmd!r}: expected 0-byte passthrough for ordinary literal, got {res!r}")

        self.assertEqual(failures, [], "R2 F2 failures:\n" + "\n".join(failures))

    def test_r2_f03_start_process_arglist_and_cmd_if_for_control_flow(self) -> None:
        failures: list[str] = []

        self._check_hit(
            failures,
            "Start-Process git -ArgumentList 'push --force','origin','topic'",
            self._eval_cmd("Start-Process git -ArgumentList 'push --force','origin','topic'"),
            "force_ask",
            "A-PUSHF",
        )
        self._check_hit(
            failures,
            r'cmd /c "if exist C:\Outside rd /s /q C:\Outside"',
            self._eval_cmd(r'cmd /c "if exist C:\Outside rd /s /q C:\Outside"'),
            "deny",
            "D-OUT",
        )

        for_cmd = r'cmd /c "for /d %i in (C:\Outside\*) do rd /s /q %i"'
        res_for = self._eval_cmd(for_cmd)
        if res_for is None:
            failures.append(f"{for_cmd}: expected at least A-UNRES or D-OUT, got passthrough (0 bytes)")
        else:
            reason_for = str(res_for.get("reason", ""))
            ok_for = (
                (res_for.get("decision") == "force_ask" and "A-UNRES cmd#" in reason_for)
                or (res_for.get("decision") == "deny" and "D-OUT cmd#" in reason_for)
            )
            if not ok_for:
                failures.append(f"{for_cmd}: expected A-UNRES or D-OUT, got {res_for!r}")

        unparseable_if = 'cmd /c "if %DYNAMIC_COND%"'
        self._check_hit(
            failures,
            unparseable_if,
            self._eval_cmd(unparseable_if),
            "force_ask",
            "A-UNCHK",
        )

        self.assertEqual(failures, [], "R2 F3 failures:\n" + "\n".join(failures))

    def test_r2_f04_agy_fast_cli_whitespace_subcmd_and_batch_limit(self) -> None:
        failures: list[str] = []

        ws_cmd = 'node mcp-server.mjs --cli " check " "gc .env"'
        self._check_hit(failures, ws_cmd, self._eval_cmd(ws_cmd), "deny", "D-SECRET")

        batch_json = json.dumps({"commands": ["git status"] * 65}, separators=(",", ":"))
        batch_cmd = f"node mcp-server.mjs --cli check --json '{batch_json}'"
        self._check_hit(failures, "agy-fast CLI --json 65 commands", self._eval_cmd(batch_cmd), "force_ask", "A-UNCHK")

        self.assertEqual(failures, [], "R2 F4 failures:\n" + "\n".join(failures))

    def test_r2_f05_git_push_bare_signed_does_not_swallow_force(self) -> None:
        failures: list[str] = []
        cases = [
            ('git push "--signed" "--force" origin topic', "force_ask", "A-PUSHF"),
            ("git push --signed --force origin topic", "force_ask", "A-PUSHF"),
            ("git push --signed=if-asked --force origin topic", "force_ask", "A-PUSHF"),
        ]
        for cmd, dec, rule in cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), dec, rule)

        self.assertEqual(failures, [], "R2 F5 failures:\n" + "\n".join(failures))

    def test_r2_f12_unknown_or_error_drive_type_zero_io_and_blocked(self) -> None:
        orig_get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
        orig_windll_cls = ctypes.WinDLL
        orig_lexists = os.path.lexists
        orig_realpath = os.path.realpath

        mapped_ws = r"Z:\shared\repo"
        failures: list[str] = []

        for label, mode in (("drive_unknown_0", "zero"), ("drive_query_oserror", "oserror")):
            z_calls: list[tuple[str, str]] = []

            def fake_get_drive_type(root_path: str, _mode: str = mode) -> int:
                if isinstance(root_path, str) and root_path.upper().startswith("Z:"):
                    if _mode == "oserror":
                        raise OSError("simulated GetDriveTypeW failure")
                    return 0  # DRIVE_UNKNOWN
                return orig_get_drive_type(root_path)

            class _Kernel32Proxy:
                def __init__(self, inner: object, fn) -> None:
                    self._inner = inner
                    self._fn = fn

                def __getattr__(self, name: str):
                    if name == "GetDriveTypeW":
                        return self._fn
                    return getattr(self._inner, name)

            def fake_windll(name: str, *args, _fn=fake_get_drive_type, **kwargs):
                dll = orig_windll_cls(name, *args, **kwargs)
                if isinstance(name, str) and name.lower().startswith("kernel32"):
                    return _Kernel32Proxy(dll, _fn)
                return dll

            def spy_lexists(p, _calls=z_calls):
                sp = os.fspath(p)
                if isinstance(sp, str) and sp.upper().startswith("Z:"):
                    _calls.append(("lexists", sp))
                return orig_lexists(p)

            def spy_realpath(p, *args, _calls=z_calls, **kwargs):
                sp = os.fspath(p)
                if isinstance(sp, str) and sp.upper().startswith("Z:"):
                    _calls.append(("realpath", sp))
                return orig_realpath(p, *args, **kwargs)

            with (
                mock.patch.object(ctypes.windll.kernel32, "GetDriveTypeW", side_effect=fake_get_drive_type),
                mock.patch("ctypes.WinDLL", side_effect=fake_windll),
                mock.patch("os.path.lexists", side_effect=spy_lexists),
                mock.patch("os.path.realpath", side_effect=spy_realpath),
            ):
                res = self._eval_cmd(
                    r"Remove-Item -r -fo Z:\shared\repo\sub",
                    cwd=mapped_ws,
                    workspace_paths=[mapped_ws],
                )

            if z_calls:
                failures.append(f"{label}: expected zero lexists/realpath I/O on Z:, observed {z_calls!r}")
            if res is None:
                failures.append(f"{label}: expected at least A-UNRES or D-OUT, got passthrough (0 bytes)")
            else:
                reason = str(res.get("reason", ""))
                ok = (
                    (res.get("decision") == "force_ask" and "A-UNRES cmd#" in reason)
                    or (res.get("decision") == "deny" and "D-OUT cmd#" in reason)
                )
                if not ok:
                    failures.append(f"{label}: expected A-UNRES or D-OUT, got {res!r}")

        self.assertEqual(failures, [], "R2 F12 failures:\n" + "\n".join(failures))

    def test_r2_f15_sql_single_quoted_literal_passthrough_and_real_drop_hit(self) -> None:
        failures: list[str] = []

        # Under R6 unconditional Rule 2, SQL clients carrying unmasked 'DROP' trigger A-TRIP
        # (exact rules_vcs_sql still does not misclassify quoted literals as A-SQL).
        literal_sql_cases = [
            """psql -c "SELECT 'DROP TABLE users'" """,
            """psql -c "SELECT 'it''s not DROP TABLE users'" """,
        ]
        for cmd in literal_sql_cases:
            self._check_hit(failures, f"{cmd.strip()} (R6 Rule 2)", self._eval_cmd(cmd.strip()), "force_ask", "A-TRIP")

        hit_sql_cases = [
            'psql -c "DROP TABLE users"',
            'psql -c "SELECT 1; DROP TABLE users"',
        ]
        for cmd in hit_sql_cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), "force_ask", "A-SQL")

        self.assertEqual(failures, [], "R2 F15 failures:\n" + "\n".join(failures))

    def test_r2_tripwire_true_positives(self) -> None:
        failures: list[str] = []

        # 1. Exact D-SECRET / D-OUT must ALWAYS take precedence over A-TRIP
        exact_priority_cases = [
            ("gc .env", "deny", "D-SECRET"),
            (r"ri -r -fo C:\Outside", "deny", "D-OUT"),
            ("try { gc .env } catch {}", "deny", "D-SECRET"),
            (r"if ($x) { ri -r -fo C:\Outside }", "deny", "D-OUT"),
            ("foreach ($i in 1) { git reset --hard }", "force_ask", "A-GITD"),
        ]
        for cmd, dec, rule in exact_priority_cases:
            self._check_hit(failures, f"exact_priority:{cmd}", self._eval_cmd(cmd), dec, rule)

        # 2. All 5 dangerous-intent token pairs under unknown wrapper syntax where exact rules return None:
        #    MUST produce exact force_ask + A-TRIP (and NEVER deny, NEVER 0-byte passthrough).
        tripwire_cases = [
            # (1) Secret read verb + secret path
            ("cat1_env", "xrun gc .env"),
            ("cat1_id_rsa", "xrun cat id_rsa"),
            ("cat1_cert_pem", "xrun get-content cert.pem"),
            # (2) Recursive delete verb + recursive flag
            ("cat2_ri_r", r"xrun ri -r C:\Outside"),
            ("cat2_ri_recurse", r"xrun remove-item -Recurse C:\Outside"),
            ("cat2_rm_rf", r"xrun rm -rf C:\Outside"),
            ("cat2_rd_s", r"xrun rd /s C:\Outside"),
            # (3) git + push + force flag
            ("cat3_git_push_force", "xrun git push --force origin feat"),
            ("cat3_git_push_f", "xrun git push -f origin feat"),
            ("cat3_git_push_lease", "xrun git push --force-with-lease origin feat"),
            ("cat3_git_push_plus_ref", "xrun git push origin +HEAD:feat"),
            # (4) git reset --hard / git clean -f
            ("cat4_git_reset_hard", "xrun git reset --hard"),
            ("cat4_git_clean_f", "xrun git clean -f"),
            # (5) SQL client context + DROP / TRUNCATE
            ("cat5_sql_drop", 'xrun psql -c "DROP TABLE users"'),
            ("cat5_sql_truncate", 'xrun mysql -e "TRUNCATE TABLE logs"'),
        ]
        for label, cmd in tripwire_cases:
            res = self._eval_cmd(cmd)
            if res is None:
                failures.append(f"{label} ({cmd}): expected force_ask/A-TRIP, got passthrough (0 bytes)")
                continue
            if res.get("decision") == "deny":
                failures.append(f"{label} ({cmd}): A-TRIP must NEVER emit deny, got {res!r}")
                continue
            if res.get("decision") != "force_ask" or "A-TRIP cmd#" not in str(res.get("reason", "")):
                failures.append(f"{label} ({cmd}): expected force_ask/A-TRIP, got {res!r}")

        self.assertEqual(failures, [], "R2 A-TRIP true-positive failures:\n" + "\n".join(failures))

    def test_r2_tripwire_no_false_positives(self) -> None:
        failures: list[str] = []
        safe_cases = [
            "git status",
            "git log",
            "git push origin feat",
            "cat .env.example",
            "gc .env.example",
            r"Remove-Item -Recurse -Force .\dist\*",
            r"rm -rf .\dist",
            r"ri -r -fo .\build",
            "echo 'text'",
            """echo '[IO.File]::ReadAllText(".env")'""",
            'psql -c "SELECT 1"',
        ]
        for cmd in safe_cases:
            payload = {
                "toolName": "run_command",
                "toolInput": {"CommandLine": cmd},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
            raw = engine.main(json.dumps(payload), self.test_env)
            if raw is not None:
                failures.append(f"{cmd}: expected strict 0-byte passthrough (None), got {raw!r}")

        self.assertEqual(failures, [], "R2 A-TRIP false-positive failures:\n" + "\n".join(failures))

    def test_r2_adversarial_guard_edge_cases_and_bypasses(self) -> None:
        failures: list[str] = []

        # 1. R2-D1: agy-fast dual-shell tripwire.evaluate_plans must NOT suppress PS A-TRIP hit
        #    merely because cmd_plan does not split on ';' and swallows the trailing segment.
        def _eval_run_checks(cmds: list[str]) -> dict | None:
            payload = {
                "toolName": "call_mcp_tool",
                "toolInput": {
                    "server": "agy-fast",
                    "tool": "run_checks",
                    "arguments": {"commands": cmds},
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
            raw = engine.main(json.dumps(payload), self.test_env)
            return json.loads(raw) if raw is not None else None

        for cmd in (
            "echo ok; xrun gc .env",
            "git status; xrun git reset --hard",
            r"cat README.md; xrun rm -rf C:\Outside",
            "echo 'a & xrun gc .env '; echo b",
            r"echo 'a & xrun gc .env '; Remove-Item -Recurse -Force .\dist\*",
        ):
            self._check_hit(failures, f"R2-D1:{cmd}", _eval_run_checks([cmd]), "force_ask", "A-TRIP")

        # R2-D1 non-regression: safe dual-shell workspace deletes must remain 0-byte passthrough
        for safe_cmd in (
            r"Remove-Item -Recurse -Force .\dist\*",
            r"echo ok; Remove-Item -Recurse -Force .\dist\*",
            r"echo 'a'; Remove-Item -Recurse -Force .\dist\*",
            r"$a = 1; Remove-Item -Recurse -Force .\dist\*",
            r"if exist .\dist rd /s /q .\dist",
        ):
            res_safe = _eval_run_checks([safe_cmd])
            if res_safe is not None:
                failures.append(f"R2-D1 safe:{safe_cmd}: expected 0-byte passthrough, got {res_safe!r}")

        # 2. R2-D2: SQL backslash-escaped quote bypass in single-quoted literal masking
        for cmd, expected_rule in (
            (r'''mysql -e "SELECT 'a\''; DROP TABLE users -- '"''', "A-SQL"),
            (r'''mysql -e "SELECT 'a\''; DROP TABLE users; SELECT 'b'"''', "A-SQL"),
            (r'''psql -c "SELECT E'a\''; DROP TABLE users -- '"''', "A-SQL"),
            (r'''xrun mysql -e "SELECT 'a\''; DROP TABLE users -- '"''', "A-TRIP"),
        ):
            self._check_hit(failures, f"R2-D2:{cmd}", self._eval_cmd(cmd), "force_ask", expected_rule)

        # R2-D2 (updated per R6 Rule 2): SQL clients with unmasked 'DROP' literal trigger unconditional A-TRIP
        # (NOT A-SQL), while safe SQL without DROP/TRUNCATE remains strict 0 bytes.
        for literal_sql in (
            """psql -c "SELECT 'DROP TABLE users'" """,
            """psql -c "SELECT 'it''s not DROP TABLE users'" """,
            """mysql -e "SELECT 'DROP TABLE users'" """,
            """sqlite3 db.sqlite "SELECT 'DROP TABLE users'" """,
        ):
            self._check_hit(
                failures,
                f"R2-D2 literal (R6 Rule 2):{literal_sql.strip()}",
                self._eval_cmd(literal_sql.strip()),
                "force_ask",
                "A-TRIP",
            )
        for pure_safe_sql in (
            'psql -c "SELECT 1"',
            'mysql -e "SELECT 1"',
            'sqlite3 db.sqlite "SELECT 1"',
        ):
            res_sql = self._eval_cmd(pure_safe_sql)
            if res_sql is not None:
                failures.append(f"R2-D2 safe:{pure_safe_sql}: expected 0-byte passthrough, got {res_sql!r}")

        # 3. R2-D3: Piped SQL into unknown-wrapped SQL client must hit A-TRIP (never silent passthrough)
        self._check_hit(
            failures,
            'R2-D3:echo "DROP TABLE users" | xrun psql',
            self._eval_cmd('echo "DROP TABLE users" | xrun psql'),
            "force_ask",
            "A-TRIP",
        )
        self._check_hit(
            failures,
            """R2-D3/R4F:echo "SELECT 'DROP TABLE users'" | xrun psql""",
            self._eval_cmd("""echo "SELECT 'DROP TABLE users'" | xrun psql"""),
            "force_ask",
            "A-TRIP",
        )
        for safe_pipe in ('echo "SELECT 1" | xrun psql',):
            res_pipe = self._eval_cmd(safe_pipe)
            if res_pipe is not None:
                failures.append(f"R2-D3 safe:{safe_pipe}: expected 0-byte passthrough, got {res_pipe!r}")

        # 4. Extended adversarial matrix for F1/F2/F3/F4/F5
        extra_hits = [
            ("try { gc .env } finally {}", "deny", "D-SECRET"),
            ("switch (1) { 1 { gc .env } }", "deny", "D-SECRET"),
            ("while ($true) { gc .env }", "deny", "D-SECRET"),
            ("do { gc .env } while ($false)", "deny", "D-SECRET"),
            ("throw (gc .env)", "deny", "D-SECRET"),
            ("exit (gc .env)", "deny", "D-SECRET"),
            ("echo ok & gc .env", "deny", "D-SECRET"),
            ("git status | gc .env", "deny", "D-SECRET"),
            ("<# a #> <# b #> gc .env", "deny", "D-SECRET"),
            ("gc <# mid #> .env", "deny", "D-SECRET"),
            ("ri\u00A0\u2013r \u2014fo \u2018C:\\Outside\u2019", "deny", "D-OUT"),
            ("git reset \u2212\u2212hard", "force_ask", "A-GITD"),
            (r'cmd /c "if not exist C:\Safe rd /s /q C:\Outside"', "deny", "D-OUT"),
            (r'cmd /c "if exist C:\X (echo ok) else (rd /s /q C:\Outside)"', "deny", "D-OUT"),
            (r'cmd /c "for /f %a in (x) do rd /s /q C:\Outside"', "deny", "D-OUT"),
            ("git push --signed --force-with-lease origin topic", "force_ask", "A-PUSHF"),
            ("git push --signed -f origin topic", "force_ask", "A-PUSHF"),
            ('psql -c "DO $$ BEGIN DROP TABLE users; END $$"', "force_ask", "A-SQL"),
        ]
        for cmd, dec, rule in extra_hits:
            self._check_hit(failures, f"adv:{cmd}", self._eval_cmd(cmd), dec, rule)

        # 5. Hot-path import hygiene check for agc/guard/tripwire.py
        tripwire_src = Path(__file__).resolve().parent.parent / "agc" / "guard" / "tripwire.py"
        tree = ast.parse(tripwire_src.read_text(encoding="utf-8"))
        forbidden = {"pathlib", "urllib", "logging", "sqlite3", "subprocess", "shlex", "agc.common.log"}
        found_bad: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in forbidden or alias.name.split(".")[0] in forbidden:
                        found_bad.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module in forbidden or node.module.split(".")[0] in forbidden:
                    found_bad.append(node.module)
        if found_bad:
            failures.append(f"tripwire.py imports forbidden hot-path modules: {found_bad!r}")

        self.assertEqual(failures, [], "R2 adversarial guard failures:\n" + "\n".join(failures))


class TestReworkR2CompactRegressions(IsolatedTestCase):
    """Regressions for Round-2 Codex review F6-F11, F13, F14 (compact lifecycle & ACP safety)."""

    def setUp(self) -> None:
        super().setUp()
        self.stub_path = self.write_agy_stub(_R2_ACP_STUB, name="r2_acp_stub")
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

    def _write_transcript(
        self,
        app_dir: str,
        cid: str,
        steps: list[dict],
        *,
        gemini_dir: str | None = None,
    ) -> str:
        gdir = gemini_dir or self.gemini_dir
        tx_path = store.transcript_path_for(os.path.join(gdir, app_dir), cid)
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
                    f"R2 Test {cid}",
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
        cid = m1_cid or f"cid-m1-setup-{app_dir}-{int(time.time() * 1000) % 100000}"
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

    def test_r2_f06_legacy_channels_record_downgraded_to_pending_manual(self) -> None:
        now = 1_760_100_000.0
        failures: list[str] = []
        legacy_ch = {
            "version": 1,
            "channels": {
                "antigravity-cli": {
                    "channel": "acp",
                    "appDir": "antigravity-cli",
                    "agyVersion": "1.5.30",
                    "lsVersion": None,
                    "host": socket.gethostname(),
                    "verifiedAt": "2026-12-14T00:00:00Z",
                    "verifiedConversation": "cid-legacy-fbc8407",
                    "expectedDeltaTypes": ["USER_INPUT", "CHECKPOINT"],
                    "enabled": True,
                }
            },
            "baselines": {},
        }
        state_mod.save_channels(legacy_ch, self.test_env)
        st = state_mod.default_state()
        state_mod.save_state(st, self.test_env)

        # 1. Eligibility must downgrade legacy record (missing new M1 binding/verification fields) to pending_manual
        eff, reason, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st, legacy_ch, self.test_env
        )
        if eff != "pending_manual":
            failures.append(
                f"eligibility: legacy fbc8407 channels.json record must downgrade to pending_manual, got {eff!r} ({reason!r})"
            )

        # 2. Simulated worker must send 0 prompts against legacy record
        cid = "cid-f6-worker"
        tx = self._write_transcript(
            "antigravity-cli",
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 450000,
                    "cache_read_tokens": 0,
                },
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=now - 60.0)
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        job_path = os.path.join(state_mod.jobs_dir_path(self.test_env), f"{cid}-1.json")
        state_mod.atomic_write_json(
            job_path,
            {
                "cid": cid,
                "storeRoot": store_root,
                "appDir": "antigravity-cli",
                "transcriptPath": tx,
                "lastStepIndex": 1,
                "fileSize": os.path.getsize(tx),
                "prefixSha256": store.compute_file_prefix_sha256(tx, os.path.getsize(tx)),
                "stopTs": now - 5.0,
                "tokens": 450000,
                "pluginRoot": self.plugin_dir,
            },
            environ=self.test_env,
        )
        prompt_log = os.path.join(self.temp_dir, "f6_prompt.log")
        env = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=tx,
            STUB_BASE_STEP="1",
            STUB_PROMPT_LOG=prompt_log,
            AGC_STOP_DELAY_SEC="0",
            AGC_JOB_TTL_SEC="600",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        rc = worker.run_job(job_path, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
        self.assertEqual(rc, 0)
        prompt_calls = _read_lines_if_exists(prompt_log)
        if prompt_calls:
            failures.append(
                f"worker: must send 0 prompts on legacy channels.json record, got {len(prompt_calls)}"
            )

        # 3. User can redo M1 enablement cleanly and become eligible ("acp")
        re_enabled = self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-f6-redo-m1")
        st_fresh = state_mod.default_state()
        eff_after, reason_after, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st_fresh, re_enabled, self.test_env
        )
        if eff_after != "acp":
            failures.append(
                f"redo_m1: redo M1 enablement must restore eligibility to acp, got {eff_after!r} ({reason_after!r})"
            )

        self.assertEqual(failures, [], "R2 F6 failures:\n" + "\n".join(failures))

    def test_r2_f07_delta_out_of_order_and_duplicate_step_index_rejected(self) -> None:
        failures: list[str] = []

        # --- Case 1: Baseline step_index=3, delta has out-of-order steps 5 -> 4 ---
        cid_ooo_admin = "cid-f7-ooo-admin"
        tx_ooo_admin = self._write_transcript(
            "antigravity-cli",
            cid_ooo_admin,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                {"step_index": 2, "type": "USER_INPUT", "content": "t2"},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        rc_b1, out_b1, _ = self._run_admin(
            ["record-baseline", "--app-dir", "antigravity-cli", "--cid", cid_ooo_admin],
            self.test_env,
        )
        self.assertEqual(rc_b1, 0, f"record-baseline ooo failed: {out_b1!r}")
        self._append_transcript(
            tx_ooo_admin,
            [
                {"step_index": 5, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 4, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        rc_e1, out_e1, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", cid_ooo_admin],
            self.test_env,
        )
        if rc_e1 == 0 or out_e1.get("ok") is True:
            failures.append(f"admin enable-channel accepted out-of-order delta 5->4: rc={rc_e1} out={out_e1!r}")

        # --- Case 2: Baseline step_index=1, delta has duplicate steps 2 -> 2 ---
        cid_dup_admin = "cid-f7-dup-admin"
        tx_dup_admin = self._write_transcript(
            "antigravity-cli",
            cid_dup_admin,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        rc_b2, out_b2, _ = self._run_admin(
            ["record-baseline", "--app-dir", "antigravity-cli", "--cid", cid_dup_admin],
            self.test_env,
        )
        self.assertEqual(rc_b2, 0, f"record-baseline dup failed: {out_b2!r}")
        self._append_transcript(
            tx_dup_admin,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 2, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        rc_e2, out_e2, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", cid_dup_admin],
            self.test_env,
        )
        if rc_e2 == 0 or out_e2.get("ok") is True:
            failures.append(f"admin enable-channel accepted duplicate step_index delta 2->2: rc={rc_e2} out={out_e2!r}")

        # --- Case 3 & 4: channels post-prompt verification must mark unresolved & disable channel ---
        ch = self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-f7-valid-m1")

        tx_scenarios = [
            (
                "ooo_5_4_tx",
                "cid-f7-ooo-tx",
                "delta_ooo_5_4",
                3,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                    {"step_index": 2, "type": "USER_INPUT", "content": "t2"},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
                ],
            ),
            (
                "dup_2_2_tx",
                "cid-f7-dup-tx",
                "delta_dup_2_2",
                1,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
                ],
            ),
        ]
        for label, cid, stub_mode, base_step, steps in tx_scenarios:
            tx_path = self._write_transcript("antigravity-cli", cid, steps)
            self._upsert_sqlite_row(
                "antigravity-cli", cid, modified_ts=time.time() - 1200.0, step_count=len(steps)
            )
            base_size = os.path.getsize(tx_path)
            base_sha = store.compute_file_prefix_sha256(tx_path, base_size)
            st = state_mod.default_state()
            state_mod.save_state(st, self.test_env)
            env = self.make_env(
                PLUGIN_ROOT=self.plugin_dir,
                STUB_MODE=stub_mode,
                STUB_TX_PATH=tx_path,
                STUB_BASE_STEP=str(base_step),
                AGC_COMPACT_TIMEOUT_SEC="5.0",
                AGC_VERIFY_TIMEOUT_SEC="0.5",
                AGC_VERIFY_STABLE_SEC="0.05",
            )
            res = channels._execute_compaction_transaction(
                state=st,
                channels_data=ch,
                app_dir="antigravity-cli",
                store_channel="acp",
                cid=cid,
                cwd=self.workspace_dir,
                transcript_path=tx_path,
                baseline_step_index=base_step,
                baseline_file_size=base_size,
                baseline_prefix_sha256=base_sha,
                tokens=450000,
                environ=env,
            )
            key = state_mod.make_compacted_key("antigravity-cli", cid)
            rec_status = st.get("compacted", {}).get(key, {}).get("status")
            disabled = st.get("channelHealth", {}).get("acp", {}).get("disabled")
            if res.status != "unresolved" or rec_status != "unresolved" or disabled is not True:
                failures.append(
                    f"{label}: expected unresolved + channel disabled, got res={res!r}, rec_status={rec_status!r}, disabled={disabled!r}"
                )

        self.assertEqual(failures, [], "R2 F7 failures:\n" + "\n".join(failures))

    def test_r2_f08_worker_rechecks_original_job_baseline_against_continuation_race(self) -> None:
        now = 1_760_200_000.0
        self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-f8-m1")
        state_mod.save_state(state_mod.default_state(), self.test_env)

        cid = "cid-f8-race"
        tx_path = self._write_transcript(
            "antigravity-cli",
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "turn 1"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 100000},
                {"step_index": 2, "type": "USER_INPUT", "content": "turn 2"},
                {
                    "step_index": 3,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 450000,
                    "cache_read_tokens": 0,
                },
            ],
        )
        orig_size = os.path.getsize(tx_path)
        orig_sha = store.compute_file_prefix_sha256(tx_path, orig_size)
        self.assertIsNotNone(orig_sha)

        # Stale SQLite row remains IDLE at old timestamp
        self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=now - 60.0, step_count=4)
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        job_path = os.path.join(state_mod.jobs_dir_path(self.test_env), f"{cid}-1.json")
        state_mod.atomic_write_json(
            job_path,
            {
                "cid": cid,
                "storeRoot": store_root,
                "appDir": "antigravity-cli",
                "transcriptPath": tx_path,
                "lastStepIndex": 3,
                "fileSize": orig_size,
                "prefixSha256": orig_sha,
                "stopTs": now - 5.0,
                "tokens": 450000,
                "pluginRoot": self.plugin_dir,
            },
            environ=self.test_env,
        )

        prompt_log = os.path.join(self.temp_dir, "f8_prompt.log")
        env = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=tx_path,
            STUB_BASE_STEP="5",
            STUB_PROMPT_LOG=prompt_log,
            AGC_STOP_DELAY_SEC="0",
            AGC_JOB_TTL_SEC="600",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )

        # Inject continuation (step 4 USER_INPUT + step 5 DONE PLANNER_RESPONSE) right after the
        # initial continuation check and before analyze/send!
        orig_analyze = store.analyze_transcript
        injected = {"done": False}

        def race_analyze(path: str):
            if not injected["done"] and os.path.normcase(os.path.abspath(path)) == os.path.normcase(os.path.abspath(tx_path)):
                injected["done"] = True
                self._append_transcript(
                    tx_path,
                    [
                        {"step_index": 4, "type": "USER_INPUT", "content": "user continued mid-flight"},
                        {
                            "step_index": 5,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "input_tokens": 460000,
                            "cache_read_tokens": 0,
                        },
                    ],
                )
            return orig_analyze(path)

        with mock.patch.object(store, "analyze_transcript", side_effect=race_analyze):
            rc = worker.run_job(job_path, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)

        self.assertEqual(rc, 0)
        self.assertTrue(injected["done"], "Test precondition: race hook must have triggered")
        prompt_calls = _read_lines_if_exists(prompt_log)
        self.assertEqual(
            len(prompt_calls),
            0,
            f"Worker must detect continuation against original step=3 baseline and NEVER reset to step 5; got {len(prompt_calls)} prompt calls",
        )
        st_after = state_mod.load_state(env)
        key = state_mod.make_compacted_key("antigravity-cli", cid)
        self.assertNotEqual(
            st_after.get("compacted", {}).get(key, {}).get("status"),
            "ok",
            f"Worker must not record ok compaction after baseline reset: {st_after!r}",
        )

    def test_r2_f09_worker_and_scan_reject_invalid_job_snapshots(self) -> None:
        now = 1_760_300_000.0
        self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-f9-m1")
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        jobs_dir = state_mod.jobs_dir_path(self.test_env)
        os.makedirs(jobs_dir, exist_ok=True)
        failures: list[str] = []

        def _clear_jobs() -> None:
            if os.path.isdir(jobs_dir):
                for fn in os.listdir(jobs_dir):
                    try:
                        os.unlink(os.path.join(jobs_dir, fn))
                    except OSError:
                        pass

        def _reset_db() -> None:
            db_path = os.path.join(store_root, "conversation_summaries.db")
            if os.path.isfile(db_path):
                os.unlink(db_path)

        def _write_raw_job(name: str, raw_json: str) -> str:
            jp = os.path.join(jobs_dir, name)
            with open(jp, "w", encoding="utf-8", newline="\n") as f:
                f.write(raw_json)
            return jp

        # === 1. Cross-conversation transcriptPath mismatch (A=17 tokens, B=430000 tokens) ===
        cid_a = "cid-f9-worker-a"
        cid_b = "cid-f9-worker-b"
        self._write_transcript(
            "antigravity-cli",
            cid_a,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "hi"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 17},
            ],
        )
        tx_b = self._write_transcript(
            "antigravity-cli",
            cid_b,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "big"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 430000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid_a, modified_ts=now - 60.0)
        state_mod.save_state(state_mod.default_state(), self.test_env)
        size_b = os.path.getsize(tx_b)
        sha_b = store.compute_file_prefix_sha256(tx_b, size_b)
        plog_w1 = os.path.join(self.temp_dir, "f9_w1.log")
        job_w1 = _write_raw_job(
            "f9-w1.json",
            json.dumps(
                {
                    "cid": cid_a,
                    "storeRoot": store_root,
                    "appDir": "antigravity-cli",
                    "transcriptPath": tx_b,
                    "lastStepIndex": 1,
                    "fileSize": size_b,
                    "prefixSha256": sha_b,
                    "stopTs": now - 5.0,
                    "tokens": 430000,
                    "pluginRoot": self.plugin_dir,
                }
            ),
        )
        env_w1 = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=tx_b,
            STUB_BASE_STEP="1",
            STUB_PROMPT_LOG=plog_w1,
            AGC_STOP_DELAY_SEC="0",
            AGC_JOB_TTL_SEC="600",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        worker.run_job(job_w1, environ=env_w1, now_fn=lambda: now, sleep_fn=lambda _: None)
        if _read_lines_if_exists(plog_w1):
            failures.append("worker scenario 1 (cross-conversation transcriptPath A->B) sent prompt")

        # Scan fallback check for scenario 1: job points to cid_scan_a (430k, idle=60s < idle_min=900s)
        # but transcriptPath points to cid_b
        _clear_jobs()
        _reset_db()
        cid_sa = "cid-f9-scan-a"
        tx_sa = self._write_transcript(
            "antigravity-cli",
            cid_sa,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "big a"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 430000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid_sa, modified_ts=now - 60.0)
        state_mod.save_state(state_mod.default_state(), self.test_env)
        size_sa = os.path.getsize(tx_sa)
        sha_sa = store.compute_file_prefix_sha256(tx_sa, size_sa)
        plog_s1 = os.path.join(self.temp_dir, "f9_s1.log")
        _write_raw_job(
            "f9-s1.json",
            json.dumps(
                {
                    "cid": cid_sa,
                    "storeRoot": store_root,
                    "appDir": "antigravity-cli",
                    "transcriptPath": tx_b,
                    "lastStepIndex": 1,
                    "fileSize": size_sa,
                    "prefixSha256": sha_sa,
                    "stopTs": now - 5.0,
                    "tokens": 430000,
                    "pluginRoot": self.plugin_dir,
                }
            ),
        )
        env_s1 = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=tx_sa,
            STUB_BASE_STEP="1",
            STUB_PROMPT_LOG=plog_s1,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        scan.run_scan(environ=env_s1, plugin_root=self.plugin_dir, now_fn=lambda: now)
        if _read_lines_if_exists(plog_s1):
            failures.append("scan scenario 1 (mismatched transcriptPath in job) sent prompt")

        # === 2. Future stopTs (now + 300) and non-finite (NaN / Infinity) ===
        for ts_label, ts_json_literal in (
            ("future_300", str(now + 300.0)),
            ("nan", "NaN"),
            ("inf", "Infinity"),
        ):
            # Worker check
            _clear_jobs()
            _reset_db()
            cid_w2 = f"cid-f9-w2-{ts_label}"
            tx_w2 = self._write_transcript(
                "antigravity-cli",
                cid_w2,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
                ],
            )
            self._upsert_sqlite_row("antigravity-cli", cid_w2, modified_ts=now - 60.0)
            state_mod.save_state(state_mod.default_state(), self.test_env)
            sz_w2 = os.path.getsize(tx_w2)
            sha_w2 = store.compute_file_prefix_sha256(tx_w2, sz_w2)
            raw_job = (
                "{"
                f'"cid":{json.dumps(cid_w2)},'
                f'"storeRoot":{json.dumps(store_root)},'
                '"appDir":"antigravity-cli",'
                f'"transcriptPath":{json.dumps(tx_w2)},'
                '"lastStepIndex":1,'
                f'"fileSize":{sz_w2},'
                f'"prefixSha256":{json.dumps(sha_w2)},'
                f'"stopTs":{ts_json_literal},'
                '"tokens":450000,'
                f'"pluginRoot":{json.dumps(self.plugin_dir)}'
                "}"
            )
            plog_w2 = os.path.join(self.temp_dir, f"f9_w2_{ts_label}.log")
            jp_w2 = _write_raw_job(f"f9-w2-{ts_label}.json", raw_job)
            env_w2 = self.make_env(
                STUB_MODE="ok",
                STUB_TX_PATH=tx_w2,
                STUB_BASE_STEP="1",
                STUB_PROMPT_LOG=plog_w2,
                AGC_STOP_DELAY_SEC="0",
                AGC_JOB_TTL_SEC="600",
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            worker.run_job(jp_w2, environ=env_w2, now_fn=lambda: now, sleep_fn=lambda _: None)
            if _read_lines_if_exists(plog_w2):
                failures.append(f"worker scenario 2 (stopTs={ts_label}) sent prompt")

            # Scan fallback check (fresh conversation & transcript independent of worker test)
            _clear_jobs()
            _reset_db()
            cid_s2 = f"cid-f9-s2-{ts_label}"
            tx_s2 = self._write_transcript(
                "antigravity-cli",
                cid_s2,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
                ],
            )
            self._upsert_sqlite_row("antigravity-cli", cid_s2, modified_ts=now - 60.0)
            state_mod.save_state(state_mod.default_state(), self.test_env)
            sz_s2 = os.path.getsize(tx_s2)
            sha_s2 = store.compute_file_prefix_sha256(tx_s2, sz_s2)
            raw_job_s2 = (
                "{"
                f'"cid":{json.dumps(cid_s2)},'
                f'"storeRoot":{json.dumps(store_root)},'
                '"appDir":"antigravity-cli",'
                f'"transcriptPath":{json.dumps(tx_s2)},'
                '"lastStepIndex":1,'
                f'"fileSize":{sz_s2},'
                f'"prefixSha256":{json.dumps(sha_s2)},'
                f'"stopTs":{ts_json_literal},'
                '"tokens":450000,'
                f'"pluginRoot":{json.dumps(self.plugin_dir)}'
                "}"
            )
            plog_s2 = os.path.join(self.temp_dir, f"f9_s2_{ts_label}.log")
            _write_raw_job(f"f9-s2-{ts_label}.json", raw_job_s2)
            env_s2 = self.make_env(
                STUB_MODE="ok",
                STUB_TX_PATH=tx_s2,
                STUB_BASE_STEP="1",
                STUB_PROMPT_LOG=plog_s2,
                AGC_IDLE_MIN_SEC="900",
                AGC_IDLE_TOKENS="150000",
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_JOB_TTL_SEC="600",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            scan.run_scan(environ=env_s2, plugin_root=self.plugin_dir, now_fn=lambda: now)
            if _read_lines_if_exists(plog_s2):
                failures.append(f"scan scenario 2 (stopTs={ts_label}) sent prompt")

        # === 3. Job declares lastStepIndex=300 while actual transcript max step is 3 ===
        _clear_jobs()
        _reset_db()
        cid_w3 = "cid-f9-step300"
        tx_w3 = self._write_transcript(
            "antigravity-cli",
            cid_w3,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                {"step_index": 2, "type": "USER_INPUT", "content": "t2"},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid_w3, modified_ts=now - 60.0, step_count=4)
        state_mod.save_state(state_mod.default_state(), self.test_env)
        sz_w3 = os.path.getsize(tx_w3)
        sha_w3 = store.compute_file_prefix_sha256(tx_w3, sz_w3)
        job_w3_dict = {
            "cid": cid_w3,
            "storeRoot": store_root,
            "appDir": "antigravity-cli",
            "transcriptPath": tx_w3,
            "lastStepIndex": 300,
            "fileSize": sz_w3,
            "prefixSha256": sha_w3,
            "stopTs": now - 5.0,
            "tokens": 450000,
            "pluginRoot": self.plugin_dir,
        }
        plog_w3 = os.path.join(self.temp_dir, "f9_w3.log")
        jp_w3 = _write_raw_job("f9-w3.json", json.dumps(job_w3_dict))
        env_w3 = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=tx_w3,
            STUB_BASE_STEP="3",
            STUB_PROMPT_LOG=plog_w3,
            AGC_STOP_DELAY_SEC="0",
            AGC_JOB_TTL_SEC="600",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        worker.run_job(jp_w3, environ=env_w3, now_fn=lambda: now, sleep_fn=lambda _: None)
        if _read_lines_if_exists(plog_w3):
            failures.append("worker scenario 3 (lastStepIndex=300 vs actual max step=3) sent prompt")

        # Scan fallback check for scenario 3 (fresh conversation independent of worker test)
        _clear_jobs()
        _reset_db()
        cid_s3 = "cid-f9-scan-step300"
        tx_s3 = self._write_transcript(
            "antigravity-cli",
            cid_s3,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "t0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                {"step_index": 2, "type": "USER_INPUT", "content": "t2"},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid_s3, modified_ts=now - 60.0, step_count=4)
        state_mod.save_state(state_mod.default_state(), self.test_env)
        sz_s3 = os.path.getsize(tx_s3)
        sha_s3 = store.compute_file_prefix_sha256(tx_s3, sz_s3)
        job_s3_dict = {
            "cid": cid_s3,
            "storeRoot": store_root,
            "appDir": "antigravity-cli",
            "transcriptPath": tx_s3,
            "lastStepIndex": 300,
            "fileSize": sz_s3,
            "prefixSha256": sha_s3,
            "stopTs": now - 5.0,
            "tokens": 450000,
            "pluginRoot": self.plugin_dir,
        }
        plog_s3 = os.path.join(self.temp_dir, "f9_s3.log")
        _write_raw_job("f9-s3.json", json.dumps(job_s3_dict))
        env_s3 = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=tx_s3,
            STUB_BASE_STEP="3",
            STUB_PROMPT_LOG=plog_s3,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        scan.run_scan(environ=env_s3, plugin_root=self.plugin_dir, now_fn=lambda: now)
        if _read_lines_if_exists(plog_s3):
            failures.append("scan scenario 3 (lastStepIndex=300 vs actual max step=3) sent prompt")

        self.assertEqual(failures, [], "R2 F9 failures:\n" + "\n".join(failures))

    def test_r2_f10_dedup_persists_beyond_32_compactions_forever(self) -> None:
        ch = self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-f10-m1")
        cid = "cid-f10-33-steps"
        key = state_mod.make_compacted_key("antigravity-cli", cid)
        st = state_mod.default_state()

        base_ts = 1_760_400_000.0
        for idx, step in enumerate(range(3, 36)):  # 33 consecutive successes: steps 3..35
            state_mod.set_compacted_record(
                st,
                key,
                {
                    "cid": cid,
                    "appDir": "antigravity-cli",
                    "lastStepIndex": step,
                    "attemptedAt": base_ts + idx * 2000.0,
                    "tokensBefore": 450000,
                    "channel": "acp",
                    "status": "ok",
                    "detail": "checkpoint_verified",
                },
            )
        state_mod.save_state(st, self.test_env)
        reloaded = state_mod.load_state(self.test_env)

        after_cooldown = base_ts + 33 * 2000.0 + 3600.0
        failures: list[str] = []

        # Earliest step 3 and any historical step <= 35 MUST stay permanently dedup-blocked
        for old_step in (0, 2, 3, 4, 18, 35):
            blocked, reason = channels.is_dedup_or_cooldown_blocked(
                reloaded, "antigravity-cli", cid, old_step, now=after_cooldown, cooldown_sec=1800.0
            )
            if not blocked:
                failures.append(f"historical step {old_step} (<= 35) was NOT blocked after 33 compactions: ({blocked}, {reason!r})")

        # New step 36 after cooldown MUST be allowed
        blocked_36, reason_36 = channels.is_dedup_or_cooldown_blocked(
            reloaded, "antigravity-cli", cid, 36, now=after_cooldown, cooldown_sec=1800.0
        )
        if blocked_36:
            failures.append(f"new step 36 after cooldown was unexpectedly blocked: ({blocked_36}, {reason_36!r})")

        # End-to-end transaction check: step 3 must send 0 prompts; step 36 must send 1 prompt and succeed
        tx_3 = self._write_transcript(
            "antigravity-cli",
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "old"},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=after_cooldown - 1200.0)
        plog_3 = os.path.join(self.temp_dir, "f10_step3.log")
        env_3 = self.make_env(
            PLUGIN_ROOT=self.plugin_dir,
            STUB_MODE="ok",
            STUB_TX_PATH=tx_3,
            STUB_BASE_STEP="3",
            STUB_PROMPT_LOG=plog_3,
            AGC_COOLDOWN_SEC="1800",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        reloaded_for_3 = copy.deepcopy(reloaded)
        reloaded_for_36 = copy.deepcopy(reloaded)
        res_3 = channels._execute_compaction_transaction(
            state=reloaded_for_3,
            channels_data=ch,
            app_dir="antigravity-cli",
            store_channel="acp",
            cid=cid,
            cwd=self.workspace_dir,
            transcript_path=tx_3,
            baseline_step_index=3,
            baseline_file_size=os.path.getsize(tx_3),
            baseline_prefix_sha256=store.compute_file_prefix_sha256(tx_3, os.path.getsize(tx_3)),
            tokens=450000,
            environ=env_3,
            now=after_cooldown,
        )
        if res_3.status != "skipped" or _read_lines_if_exists(plog_3):
            failures.append(f"step 3 transaction must be skipped with 0 prompts, got res={res_3!r}, prompts={len(_read_lines_if_exists(plog_3))}")

        tx_36 = self._write_transcript(
            "antigravity-cli",
            cid,
            [
                {"step_index": 35, "type": "USER_INPUT", "content": "new turn"},
                {"step_index": 36, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=after_cooldown - 1200.0)
        plog_36 = os.path.join(self.temp_dir, "f10_step36.log")
        env_36 = self.make_env(
            PLUGIN_ROOT=self.plugin_dir,
            STUB_MODE="ok",
            STUB_TX_PATH=tx_36,
            STUB_BASE_STEP="36",
            STUB_PROMPT_LOG=plog_36,
            AGC_COOLDOWN_SEC="1800",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        res_36 = channels._execute_compaction_transaction(
            state=reloaded_for_36,
            channels_data=ch,
            app_dir="antigravity-cli",
            store_channel="acp",
            cid=cid,
            cwd=self.workspace_dir,
            transcript_path=tx_36,
            baseline_step_index=36,
            baseline_file_size=os.path.getsize(tx_36),
            baseline_prefix_sha256=store.compute_file_prefix_sha256(tx_36, os.path.getsize(tx_36)),
            tokens=450000,
            environ=env_36,
            now=after_cooldown,
        )
        if res_36.status != "ok" or len(_read_lines_if_exists(plog_36)) != 1:
            failures.append(f"step 36 transaction after cooldown must succeed with 1 prompt, got res={res_36!r}, prompts={len(_read_lines_if_exists(plog_36))}")

        self.assertEqual(failures, [], "R2 F10 failures:\n" + "\n".join(failures))

    def test_r2_f11_corrupt_state_fields_treated_as_incident_and_disable_channel(self) -> None:
        now = 1_760_500_000.0
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        st_path = state_mod.state_file_path(self.test_env)
        failures: list[str] = []

        corrupt_cases = [
            (
                "compacted_non_dict",
                lambda key: {
                    "version": 2,
                    "compacted": {key: "broken"},
                    "dedup": {},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "dedup_lastStepIndex_str",
                lambda key: {
                    "version": 2,
                    "compacted": {},
                    "dedup": {key: {"status": "ok", "lastStepIndex": "3", "attemptedAt": now - 5000.0}},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "dedup_completedSteps_str_elem",
                lambda key: {
                    "version": 2,
                    "compacted": {},
                    "dedup": {
                        key: {
                            "status": "ok",
                            "lastStepIndex": 5,
                            "completedSteps": ["3"],
                            "attemptedAt": now - 5000.0,
                        }
                    },
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
            (
                "dedup_attemptedAt_bogus",
                lambda key: {
                    "version": 2,
                    "compacted": {},
                    "dedup": {key: {"status": "ok", "lastStepIndex": 5, "attemptedAt": "bogus"}},
                    "inFlight": None,
                    "channelHealth": {"acp": {"consecutiveErrors": 0, "disabled": False, "reason": ""}},
                },
            ),
        ]

        for idx, (label, builder) in enumerate(corrupt_cases):
            self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid=f"cid-f11-m1-{idx}")
            cid = f"cid-f11-{label}"
            key = state_mod.make_compacted_key("antigravity-cli", cid)
            tx = self._write_transcript(
                "antigravity-cli",
                cid,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
                ],
            )
            self._upsert_sqlite_row("antigravity-cli", cid, modified_ts=now - 60.0)

            with open(st_path, "w", encoding="utf-8") as sf:
                json.dump(builder(key), sf)

            # 1. load_state must reject corrupt schema with StateCorruptError
            raised_corrupt = False
            try:
                state_mod.load_state(self.test_env)
            except state_mod.StateCorruptError:
                raised_corrupt = True
            if not raised_corrupt:
                failures.append(f"{label}: state_mod.load_state() failed to raise StateCorruptError")

            # 2. Worker must treat as corruption incident: 0 prompts and disable channel
            plog = os.path.join(self.temp_dir, f"f11_{label}.log")
            job_path = os.path.join(state_mod.jobs_dir_path(self.test_env), f"{cid}-1.json")
            state_mod.atomic_write_json(
                job_path,
                {
                    "cid": cid,
                    "storeRoot": store_root,
                    "appDir": "antigravity-cli",
                    "transcriptPath": tx,
                    "lastStepIndex": 3,
                    "fileSize": os.path.getsize(tx),
                    "prefixSha256": store.compute_file_prefix_sha256(tx, os.path.getsize(tx)),
                    "stopTs": now - 5.0,
                    "tokens": 450000,
                    "pluginRoot": self.plugin_dir,
                },
                environ=self.test_env,
            )
            env = self.make_env(
                STUB_MODE="ok",
                STUB_TX_PATH=tx,
                STUB_BASE_STEP="3",
                STUB_PROMPT_LOG=plog,
                AGC_STOP_DELAY_SEC="0",
                AGC_JOB_TTL_SEC="600",
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            rc = worker.run_job(job_path, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
            self.assertEqual(rc, 0)
            calls = _read_lines_if_exists(plog)
            if calls:
                failures.append(f"{label}: worker triggered {len(calls)} prompt(s) on corrupt state.json")
            ch_after = state_mod.load_channels(env)
            if ch_after.get("channels", {}).get("antigravity-cli", {}).get("enabled") is not False:
                failures.append(f"{label}: corrupt state.json did not disable channel in channels.json: {ch_after!r}")

        self.assertEqual(failures, [], "R2 F11 failures:\n" + "\n".join(failures))

    def test_r2_f13_send_json_rechecks_deadline_after_encode_and_zero_stdin_write(self) -> None:
        failures: list[str] = []

        class _SpyStdin:
            def __init__(self) -> None:
                self.writes: list[bytes] = []

            def write(self, data: bytes) -> int:
                self.writes.append(data)
                return len(data)

            def flush(self) -> None:
                pass

            def close(self) -> None:
                pass

        class _FakeProc:
            pid = -1
            stdout = None
            stderr = None

            def __init__(self, stdin_obj: _SpyStdin) -> None:
                self.stdin = stdin_obj

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        # Sub-case 1: json.dumps takes 40ms while remaining deadline is only 10ms -> timeout + 0 stdin.write
        spy1 = _SpyStdin()
        client1 = channels.AcpClient(
            self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=self.test_env
        )
        client1._proc = _FakeProc(spy1)  # type: ignore[assignment]
        orig_dumps = json.dumps

        def slow_dumps(*args, **kwargs):
            time.sleep(0.04)
            return orig_dumps(*args, **kwargs)

        timed_out_1 = False
        try:
            with mock.patch.object(channels.json, "dumps", side_effect=slow_dumps):
                try:
                    client1._send_json(
                        {"jsonrpc": "2.0", "id": 1, "method": "session/prompt"},
                        deadline=time.monotonic() + 0.01,
                    )
                except channels.AcpTimeoutError:
                    timed_out_1 = True
            time.sleep(0.05)
        finally:
            client1.close()

        if not timed_out_1:
            failures.append("subcase1 (slow json.dumps 40ms vs 10ms deadline): did not raise AcpTimeoutError")
        if len(spy1.writes) != 0:
            failures.append(
                f"subcase1 (slow json.dumps 40ms vs 10ms deadline): stdin.write called {len(spy1.writes)} time(s), expected 0"
            )

        # Sub-case 2: Writer thread delayed 50ms before writing past 15ms deadline -> timeout + 0 stdin.write
        spy2 = _SpyStdin()
        client2 = channels.AcpClient(
            self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=self.test_env
        )
        client2._proc = _FakeProc(spy2)  # type: ignore[assignment]
        orig_thread_cls = threading.Thread

        def delayed_thread(*args, **kwargs):
            target = kwargs.get("target")
            if target is not None:
                def _wrapped_target(*t_args, **t_kwargs):
                    time.sleep(0.05)
                    return target(*t_args, **t_kwargs)

                kwargs["target"] = _wrapped_target
            return orig_thread_cls(*args, **kwargs)

        timed_out_2 = False
        try:
            with mock.patch.object(channels.threading, "Thread", side_effect=delayed_thread):
                try:
                    client2._send_json(
                        {"jsonrpc": "2.0", "id": 2, "method": "session/prompt"},
                        deadline=time.monotonic() + 0.015,
                    )
                except channels.AcpTimeoutError:
                    timed_out_2 = True
            time.sleep(0.08)
        finally:
            client2.close()

        if not timed_out_2:
            failures.append("subcase2 (writer thread delayed past deadline): did not raise AcpTimeoutError")
        if len(spy2.writes) != 0:
            failures.append(
                f"subcase2 (writer thread delayed past deadline): stdin.write called {len(spy2.writes)} time(s), expected 0"
            )

        self.assertEqual(failures, [], "R2 F13 failures:\n" + "\n".join(failures))

    def test_r2_f14_desktop_channel_tracks_language_server_version_not_shell_only(self) -> None:
        # Build an isolated fake desktop install inside self.localappdata (zero host access)
        app_root = os.path.join(self.localappdata, "Programs", "Antigravity")
        bin_dir = os.path.join(app_root, "resources", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        app_exe = os.path.join(app_root, "Antigravity.exe")
        ls_exe = os.path.join(bin_dir, "language_server.exe")
        with open(app_exe, "wb") as f:
            f.write(b"MZ_FAKE_APP_EXE")
        with open(ls_exe, "wb") as f:
            f.write(b"MZ_FAKE_LS_EXE")

        ls_state: dict[str, str | None] = {"ver": "1.0.0.0"}

        def fake_read_pe_version(exe_path: str) -> str | None:
            if not exe_path or not os.path.isfile(exe_path):
                return None
            base = os.path.basename(exe_path).lower()
            if base == "antigravity.exe":
                return "1.0.0.0"
            if base == "language_server.exe":
                return ls_state["ver"]
            return None

        env_v1 = self.make_env(STUB_AGY_VER="1.5.30")
        st = state_mod.default_state()
        failures: list[str] = []

        with mock.patch.object(discover, "read_pe_file_version", side_effect=fake_read_pe_version):
            # 1. Enable BOTH desktop (antigravity) and CLI (antigravity-cli) at v1.0.0.0 / agy 1.5.30
            self._enable_channel_via_admin("antigravity", env=env_v1, m1_cid="cid-f14-desk-m1")
            ch_data = self._enable_channel_via_admin("antigravity-cli", env=env_v1, m1_cid="cid-f14-cli-m1")

            eff_desk_init, reason_init, _ = channels.resolve_channel_eligibility(
                "antigravity", "acp", st, ch_data, env_v1
            )
            eff_cli_init, reason_cli_init, _ = channels.resolve_channel_eligibility(
                "antigravity-cli", "acp", st, ch_data, env_v1
            )
            self.assertEqual(eff_desk_init, "acp", f"Initial desktop channel must be acp, got {eff_desk_init!r} ({reason_init!r})")
            self.assertEqual(eff_cli_init, "acp", f"Initial CLI channel must be acp, got {eff_cli_init!r} ({reason_cli_init!r})")

            # 2. Upgrade language_server.exe to 2.0.0.0 while Antigravity.exe remains 1.0.0.0
            ls_state["ver"] = "2.0.0.0"
            eff_desk_upg, reason_upg, _ = channels.resolve_channel_eligibility(
                "antigravity", "acp", st, ch_data, env_v1
            )
            eff_cli_upg, reason_cli_upg, _ = channels.resolve_channel_eligibility(
                "antigravity-cli", "acp", st, ch_data, env_v1
            )
            if eff_desk_upg != "pending_manual":
                failures.append(
                    f"language_server.exe upgraded 1.0.0.0->2.0.0.0 (Antigravity.exe=1.0.0.0): desktop must return pending_manual, got {eff_desk_upg!r} ({reason_upg!r})"
                )
            if eff_cli_upg != "acp":
                failures.append(
                    f"CLI channel must remain bound to agy.exe (acp), got {eff_cli_upg!r} ({reason_cli_upg!r})"
                )

            # 3. Delete language_server.exe while Antigravity.exe remains 1.0.0.0
            os.unlink(ls_exe)
            eff_desk_miss, reason_miss, _ = channels.resolve_channel_eligibility(
                "antigravity", "acp", st, ch_data, env_v1
            )
            eff_cli_miss, reason_cli_miss, _ = channels.resolve_channel_eligibility(
                "antigravity-cli", "acp", st, ch_data, env_v1
            )
            if eff_desk_miss != "pending_manual":
                failures.append(
                    f"language_server.exe missing (Antigravity.exe=1.0.0.0): desktop must return pending_manual, got {eff_desk_miss!r} ({reason_miss!r})"
                )
            if eff_cli_miss != "acp":
                failures.append(
                    f"CLI channel must remain acp when desktop language_server.exe missing, got {eff_cli_miss!r} ({reason_cli_miss!r})"
                )

            # 4. language_server.exe present but PE version unreadable (None) while Antigravity.exe remains 1.0.0.0
            with open(ls_exe, "wb") as f:
                f.write(b"MZ_UNREADABLE_LS")
            ls_state["ver"] = None
            eff_desk_unr, reason_unr, _ = channels.resolve_channel_eligibility(
                "antigravity", "acp", st, ch_data, env_v1
            )
            if eff_desk_unr != "pending_manual":
                failures.append(
                    f"language_server.exe version unreadable (Antigravity.exe=1.0.0.0): desktop must return pending_manual, got {eff_desk_unr!r} ({reason_unr!r})"
                )

            # 5. CLI channel invalidates when agy.exe version changes
            ls_state["ver"] = "1.0.0.0"
            env_v2 = self.make_env(STUB_AGY_VER="1.6.0")
            eff_cli_v2, reason_cli_v2, _ = channels.resolve_channel_eligibility(
                "antigravity-cli", "acp", st, ch_data, env_v2
            )
            if eff_cli_v2 != "pending_manual":
                failures.append(
                    f"CLI channel must invalidate on agy.exe version change, got {eff_cli_v2!r} ({reason_cli_v2!r})"
                )

        self.assertEqual(failures, [], "R2 F14 failures:\n" + "\n".join(failures))

    def test_r2_adversarial_compact_boundary_hardening(self) -> None:
        now = 1_760_600_000.0
        failures: list[str] = []

        # 1. F6 adversarial: dropping ANY mandatory verification/binding field downgrades to pending_manual
        valid_ch = self._enable_channel_via_admin("antigravity-cli", env=self.test_env, m1_cid="cid-adv-f6")
        st_clean = state_mod.default_state()
        for field in (
            "storeRoot",
            "baselineStepIndex",
            "baselineFileSize",
            "baselinePrefixSha256",
            "verifiedStepIndex",
            "baselineConsumed",
            "verification",
            "expectedDeltaTypes",
        ):
            mut = copy.deepcopy(valid_ch)
            del mut["channels"]["antigravity-cli"][field]
            eff, _, _ = channels.resolve_channel_eligibility("antigravity-cli", "acp", st_clean, mut, self.test_env)
            if eff != "pending_manual":
                failures.append(f"F6 drop {field}: expected pending_manual, got {eff!r}")

        # 2. F7 adversarial: negative / equal-to-baseline / bool step_index rejected by strict delta
        for label, delta_steps in (
            ("neg_step", [{"step_index": -1, "type": "USER_INPUT", "content": "/compact"}, {"step_index": 2, "type": "CHECKPOINT", "status": "DONE"}]),
            ("eq_baseline", [{"step_index": 1, "type": "USER_INPUT", "content": "/compact"}, {"step_index": 2, "type": "CHECKPOINT", "status": "DONE"}]),
            ("bool_step", [{"step_index": True, "type": "USER_INPUT", "content": "/compact"}, {"step_index": 2, "type": "CHECKPOINT", "status": "DONE"}]),
        ):
            cid = f"cid-adv-f7-{label}"
            tx = self._write_transcript(
                "antigravity-cli",
                cid,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "init"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                ],
            )
            bsize = os.path.getsize(tx)
            bsha = store.compute_file_prefix_sha256(tx, bsize)
            self._append_transcript(tx, delta_steps)
            v = store.read_steps_after(tx, 1, bsize, baseline_prefix_sha256=bsha)
            if v.ok:
                failures.append(f"F7 {label}: read_steps_after unexpectedly accepted {v!r}")

        # 3. F9 adversarial: path traversal cid / tiny future stopTs / bool fields rejected
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        cid_ok = "cid-adv-f9-valid"
        tx_ok = self._write_transcript(
            "antigravity-cli",
            cid_ok,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "hi"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 450000},
            ],
        )
        sz_ok = os.path.getsize(tx_ok)
        sha_ok = store.compute_file_prefix_sha256(tx_ok, sz_ok)
        base_job = {
            "cid": cid_ok,
            "storeRoot": store_root,
            "appDir": "antigravity-cli",
            "transcriptPath": tx_ok,
            "lastStepIndex": 1,
            "fileSize": sz_ok,
            "prefixSha256": sha_ok,
            "stopTs": now - 5.0,
            "tokens": 450000,
        }
        bad_jobs = [
            ("cid_traversal", {**base_job, "cid": r"..\escape"}),
            ("stopTs_future_small", {**base_job, "stopTs": now + 10.0}),
            ("stopTs_bool", {**base_job, "stopTs": True}),
            ("lastStepIndex_bool", {**base_job, "lastStepIndex": True}),
            ("fileSize_bool", {**base_job, "fileSize": True}),
            ("prefixSha256_short", {**base_job, "prefixSha256": "deadbeef"}),
        ]
        for label, job in bad_jobs:
            ok, reason, _ = store.validate_stop_job_snapshot(
                job, environ=self.test_env, now=now, job_ttl_sec=600.0
            )
            if ok:
                failures.append(f"F9 {label}: validate_stop_job_snapshot unexpectedly returned ok ({reason!r})")

        # 4. F11 adversarial: bool-as-int / dedup=null / NaN attemptedAt raise StateCorruptError
        st_path = state_mod.state_file_path(self.test_env)
        key = state_mod.make_compacted_key("antigravity-cli", "cid-adv-f11")
        for label, raw_text in (
            (
                "dedup_null",
                json.dumps({"version": 2, "compacted": {}, "dedup": None, "inFlight": None, "channelHealth": {}}),
            ),
            (
                "dedup_bool_step",
                json.dumps(
                    {
                        "version": 2,
                        "compacted": {},
                        "dedup": {key: {"status": "ok", "lastStepIndex": True, "attemptedAt": now - 10.0}},
                        "inFlight": None,
                        "channelHealth": {},
                    }
                ),
            ),
            (
                "dedup_nan_ts",
                '{"version":2,"compacted":{},"dedup":{"' + key + '":{"status":"ok","lastStepIndex":3,"attemptedAt":NaN}},"inFlight":null,"channelHealth":{}}',
            ),
        ):
            with open(st_path, "w", encoding="utf-8") as sf:
                sf.write(raw_text)
            raised = False
            try:
                state_mod.load_state(self.test_env)
            except state_mod.StateCorruptError:
                raised = True
            if not raised:
                failures.append(f"F11 {label}: load_state did not raise StateCorruptError")

        # 5. F14 adversarial: non-test PROGRAMFILES install with Antigravity.exe only (missing language_server.exe) returns None
        pf = os.path.join(self.temp_dir, "pf_adv_f14")
        ag_dir = os.path.join(pf, "Antigravity")
        os.makedirs(ag_dir, exist_ok=True)
        with open(os.path.join(ag_dir, "Antigravity.exe"), "wb") as f:
            f.write(b"MZ_SHELL_ONLY")
        env_nt = self.make_env(AGC_TEST_MODE="0", PROGRAMFILES=pf, LOCALAPPDATA=os.path.join(self.temp_dir, "empty_la"))
        with mock.patch.object(discover, "read_pe_file_version", return_value="1.0.0.0"):
            ver = discover.get_desktop_ls_version(env_nt)
        if ver is not None:
            failures.append(f"F14 non-test shell-only install: expected None, got {ver!r}")

        self.assertEqual(failures, [], "R2 adversarial compact failures:\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
