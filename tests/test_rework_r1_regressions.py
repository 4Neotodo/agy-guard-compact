"""Stage-4 Round-1 Rework Regression Tests (Codex review items #1-#16).

Every test class inherits tests._helpers.IsolatedTestCase and strictly obeys §6 safety
boundaries (no host ~/.gemini access, no real agy.exe execution, no real scheduled tasks).
"""

from __future__ import annotations

import contextlib
import ctypes
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import textwrap
import threading
import time
import unittest
from unittest import mock

from agc.compact import admin, channels, discover, state as state_mod, store, worker
from agc.guard import engine, paths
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

_R1_ACP_STUB = textwrap.dedent(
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
            if mode == "append_user_during_load" and tx_path:
                with open(tx_path, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps(
                            {
                                "step_index": base_step + 1,
                                "type": "USER_INPUT",
                                "content": "user resumed during session load",
                            }
                        )
                        + "\\n"
                    )
                    tf.flush()
            if mode == "load_error_sentinel":
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32088,
                            "message": "load secret leak FAKE_SENTINEL_BETA token",
                        },
                    }
                )
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {"loaded": True}})
        elif method == "session/prompt":
            log_prompt(msg)
            if mode == "prompt_error_sentinel":
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32099,
                            "message": "prompt secret leak FAKE_SENTINEL_ALPHA token",
                        },
                    }
                )
                continue
            if mode == "delta_corrupt_line" and tx_path:
                with open(tx_path, "a", encoding="utf-8") as tf:
                    tf.write("{broken json line without closing brace\\n")
                    tf.write(
                        json.dumps(
                            {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"}
                        )
                        + "\\n"
                    )
                    tf.write(
                        json.dumps(
                            {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"}
                        )
                        + "\\n"
                    )
                    tf.flush()
            elif mode == "delta_unindexed_planner_then_checkpoint" and tx_path:
                with open(tx_path, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps(
                            {
                                "type": "PLANNER_RESPONSE",
                                "status": "DONE",
                                "content": "unindexed model reply",
                            }
                        )
                        + "\\n"
                    )
                    tf.write(
                        json.dumps(
                            {"step_index": base_step + 1, "type": "CHECKPOINT", "status": "DONE"}
                        )
                        + "\\n"
                    )
                    tf.flush()
            elif mode == "delta_replace_longer_file" and tx_path:
                with open(tx_path, "w", encoding="utf-8", newline="\\n") as tf:
                    tf.write(
                        json.dumps(
                            {
                                "step_index": 0,
                                "type": "USER_INPUT",
                                "content": "COMPLETELY_REPLACED_PREFIX_" + ("X" * 1024),
                            }
                        )
                        + "\\n"
                    )
                    tf.write(
                        json.dumps(
                            {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"}
                        )
                        + "\\n"
                    )
                    tf.write(
                        json.dumps(
                            {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"}
                        )
                        + "\\n"
                    )
                    tf.flush()
            elif tx_path:
                with open(tx_path, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps(
                            {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"}
                        )
                        + "\\n"
                    )
                    tf.write(
                        json.dumps(
                            {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"}
                        )
                        + "\\n"
                    )
                    tf.flush()
            send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
    """
)


def _iso_from_epoch(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000+00:00")


def _extract_g7_run_script(ci_yml_path: str) -> str:
    """Extract the literal `run: |` PowerShell block of `G7 Production residue scan` from ci.yml."""
    with open(ci_yml_path, "r", encoding="utf-8-sig") as f:
        lines = f.read().splitlines()

    step_idx = -1
    for i, line in enumerate(lines):
        if "G7 Production residue scan" in line:
            step_idx = i
            break
    if step_idx < 0:
        raise AssertionError("G7 Production residue scan step not found in ci.yml")

    run_idx = -1
    for j in range(step_idx + 1, len(lines)):
        stripped = lines[j].strip()
        if stripped.startswith("- name:") or stripped.startswith("- uses:"):
            break
        if stripped.startswith("run:"):
            run_idx = j
            break
    if run_idx < 0:
        raise AssertionError("G7 step missing run block in ci.yml")

    run_indent = len(lines[run_idx]) - len(lines[run_idx].lstrip(" "))
    body_lines: list[str] = []
    block_indent: int | None = None
    for k in range(run_idx + 1, len(lines)):
        raw = lines[k]
        if not raw.strip():
            body_lines.append("")
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= run_indent:
            break
        if block_indent is None:
            block_indent = indent
        body_lines.append(raw[block_indent:] if len(raw) >= block_indent else raw.lstrip(" "))

    return "\n".join(body_lines).strip() + "\n"


def _read_lines_if_exists(path: str) -> list[str]:
    if not path or not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        return f.read().splitlines()


def _rmtree_readonly_safe(path: str) -> None:
    def _onexc(func, target, _exc):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            pass

    if os.path.exists(path):
        shutil.rmtree(path, onexc=_onexc)


class TestReworkR1GuardRegressions(IsolatedTestCase):
    """Regressions for Codex review #1-#5, #10, #11 (PreToolUse guardrail)."""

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

    def _eval_payload(
        self,
        payload: dict,
        *,
        env: dict[str, str] | None = None,
    ) -> dict | None:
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
            failures.append(
                f"{label}: expected {expected_decision}/{expected_rule}, got {res!r}"
            )

    def test_r1_01_ps_grouping_assign_call_operator_and_lazy_verify(self) -> None:
        failures: list[str] = []

        cases = [
            ("(Get-Content -Raw .env)", "deny", "D-SECRET"),
            ("$val = gc .env; Write-Output $val", "deny", "D-SECRET"),
            ("&'gc' .env", "deny", "D-SECRET"),
            (r"pwsh -c '(ri -r -fo C:\Outside)'", "deny", "D-OUT"),
            ("(git reset --hard)", "force_ask", "A-GITD"),
        ]
        for cmd, dec, rule in cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), dec, rule)

        lazy_verify_payload = {
            "toolName": "call_mcp_tool",
            "toolInput": {
                "ServerName": "agy-fast",
                "ToolName": "apply_edits",
                "Arguments": json.dumps({"verify": "$v = gc .env"}),
            },
            "cwd": self.workspace_dir,
            "workspacePaths": [self.workspace_dir],
        }
        self._check_hit(
            failures,
            "call_mcp_tool apply_edits.verify='$v = gc .env'",
            self._eval_payload(lazy_verify_payload),
            "deny",
            "D-SECRET",
        )

        self.assertEqual(failures, [], "R1 #1 failures:\n" + "\n".join(failures))

    def test_r1_02_ps_provider_prefix_paren_array_colon_and_dynamic_whatif(self) -> None:
        failures: list[str] = []

        hit_cases = [
            (r"ri -r -fo FileSystem::C:\Outside", "deny", "D-OUT"),
            (r"ri -r -fo ('C:\Outside')", "deny", "D-OUT"),
            (r'ri -r -fo @("C:\Outside")', "deny", "D-OUT"),
            (r"Remove-Item -Pa:'.\dist','C:\Outside' -R -Fo", "deny", "D-OUT"),
            (r"gc -Path:'.env','visible.txt'", "deny", "D-SECRET"),
            (r"Remove-Item -r -fo C:\Outside -WhatIf:$flag", "deny", "D-OUT"),
            (r"ri -r -fo (Get-Foo)", "force_ask", "A-UNRES"),
            (r"ri -r -fo $dynamicDir", "force_ask", "A-UNRES"),
        ]
        for cmd, dec, rule in hit_cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), dec, rule)

        for dry_cmd in (
            r"Remove-Item -r -fo C:\Outside -WhatIf",
            r"Remove-Item -r -fo C:\Outside -WhatIf:$true",
        ):
            res = self._eval_cmd(dry_cmd)
            if res is not None:
                failures.append(f"{dry_cmd}: expected literal WhatIf passthrough, got {res!r}")

        self.assertEqual(failures, [], "R1 #2 failures:\n" + "\n".join(failures))

    def test_r1_03_after_cd_propagation_pwsh_wd_start_process_and_ps_cmd_delete(self) -> None:
        failures: list[str] = []

        # 1. cd C:\Outside; cmd /c "rd /s /q sub" -> at least A-UNRES (or stricter D-OUT)
        res_cd = self._eval_cmd(r'cd C:\Outside; cmd /c "rd /s /q sub"')
        if res_cd is None:
            failures.append('cd C:\\Outside; cmd /c "rd /s /q sub": expected >= A-UNRES, got passthrough')
        else:
            reason = str(res_cd.get("reason", ""))
            ok_cd = (
                (res_cd.get("decision") == "force_ask" and "A-UNRES cmd#" in reason)
                or (res_cd.get("decision") == "deny" and ("D-OUT cmd#" in reason or "D-CRIT cmd#" in reason))
            )
            if not ok_cd:
                failures.append(
                    f'cd C:\\Outside; cmd /c "rd /s /q sub": expected A-UNRES or D-OUT, got {res_cd!r}'
                )

        # 2-6. pwsh -WorkingDirectory, Start-Process -ArgumentList, bare cmd-style delete in PS
        cases = [
            (r"pwsh -WorkingDirectory C:\Outside -Command 'ri -r -fo .\bin'", "deny", "D-OUT"),
            ("Start-Process -FilePath git -ArgumentList 'push --force origin topic'", "force_ask", "A-PUSHF"),
            (r"rmdir /s /q C:\Outside", "deny", "D-OUT"),
            (r"rd /s /q C:\Outside", "deny", "D-OUT"),
            (r"del /s /q C:\Outside", "deny", "D-OUT"),
            (r"rd /s /q $dynamicTarget", "force_ask", "A-UNRES"),
            (r"del /s /q $dynamicTarget", "force_ask", "A-UNRES"),
        ]
        for cmd, dec, rule in cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), dec, rule)

        self.assertEqual(failures, [], "R1 #3 failures:\n" + "\n".join(failures))

    def test_r1_04_agy_fast_cli_nested_cwd_stdin_and_edit_from_file(self) -> None:
        failures: list[str] = []

        cases = [
            (
                r"""node mcp-server.mjs --cli check --cwd C:\Outside --json '{"commands":[{"cwd":"sub","command":"ri -r -fo cache"}]}'""",
                "deny",
                "D-OUT",
            ),
            (
                "Get-Content checks.json | node mcp-server.mjs --cli check --stdin",
                "force_ask",
                "A-UNCHK",
            ),
            (
                "node mcp-server.mjs --cli edit --from-file tmp.json --verify 'gc .env'",
                "deny",
                "D-SECRET",
            ),
            (
                "node mcp-server.mjs --cli edit --from-file tmp.json",
                "force_ask",
                "A-UNCHK",
            ),
            (
                """node mcp-server.mjs --cli check --from-file bad.json --json '{"commands":["echo ok"]}'""",
                "force_ask",
                "A-UNCHK",
            ),
            (
                """Get-Content checks.json | node mcp-server.mjs --cli check --stdin --json '{"commands":["echo ok"]}'""",
                "force_ask",
                "A-UNCHK",
            ),
        ]
        for cmd, dec, rule in cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), dec, rule)

        self.assertEqual(failures, [], "R1 #4 failures:\n" + "\n".join(failures))

    def test_r1_05_quoted_flags_and_dashdash_semantics(self) -> None:
        failures: list[str] = []

        hit_cases = [
            ("""bash -c 'rm "-rf" /outside'""", "deny", "D-OUT"),
            ('git push "--force" origin topic', "force_ask", "A-PUSHF"),
            ("git push '-f' origin topic", "force_ask", "A-PUSHF"),
            ('docker compose down "-v"', "force_ask", "A-DOCK"),
        ]
        for cmd, dec, rule in hit_cases:
            self._check_hit(failures, cmd, self._eval_cmd(cmd), dec, rule)

        # Under R6 unconditional Rule 2, `git push origin -- --force` still does NOT trigger exact A-PUSHF
        # (because '--' ends option parsing in rules_vcs_sql), while unconditional tripwire raises A-TRIP.
        res_dd = self._eval_cmd("git push origin -- --force")
        self._check_hit(failures, "git push origin -- --force (R6 Rule 2)", res_dd, "force_ask", "A-TRIP")

        self.assertEqual(failures, [], "R1 #5 failures:\n" + "\n".join(failures))

    def test_r1_10_mapped_network_drive_excluded_and_zero_io(self) -> None:
        orig_get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
        orig_windll_cls = ctypes.WinDLL

        def fake_get_drive_type(root_path: str) -> int:
            if isinstance(root_path, str) and root_path.upper().startswith("Z:"):
                return 4  # DRIVE_REMOTE
            return orig_get_drive_type(root_path)

        class _Kernel32Proxy:
            def __init__(self, inner: object) -> None:
                self._inner = inner

            def __getattr__(self, name: str):
                if name == "GetDriveTypeW":
                    return fake_get_drive_type
                return getattr(self._inner, name)

        def fake_windll(name: str, *args, **kwargs):
            dll = orig_windll_cls(name, *args, **kwargs)
            if isinstance(name, str) and name.lower().startswith("kernel32"):
                return _Kernel32Proxy(dll)
            return dll

        z_calls: list[tuple[str, str]] = []
        orig_lexists = os.path.lexists
        orig_realpath = os.path.realpath

        def spy_lexists(p):
            sp = os.fspath(p)
            if isinstance(sp, str) and sp.upper().startswith("Z:"):
                z_calls.append(("lexists", sp))
            return orig_lexists(p)

        def spy_realpath(p, *args, **kwargs):
            sp = os.fspath(p)
            if isinstance(sp, str) and sp.upper().startswith("Z:"):
                z_calls.append(("realpath", sp))
            return orig_realpath(p, *args, **kwargs)

        mapped_ws = r"Z:\shared\repo"
        with (
            mock.patch.object(ctypes.windll.kernel32, "GetDriveTypeW", side_effect=fake_get_drive_type),
            mock.patch("ctypes.WinDLL", side_effect=fake_windll),
            mock.patch("os.path.lexists", side_effect=spy_lexists),
            mock.patch("os.path.realpath", side_effect=spy_realpath),
        ):
            safe_roots = paths.compute_safe_roots([mapped_ws], mapped_ws, self.test_env)
            z_roots = [r for r in safe_roots if r.upper().startswith("Z:")]
            self.assertEqual(
                z_roots,
                [],
                f"Mapped network drive Z: must be excluded from safe_roots, got {safe_roots!r}",
            )

            res = self._eval_cmd(
                r"Remove-Item -r -fo Z:\shared\repo\sub",
                cwd=mapped_ws,
                workspace_paths=[mapped_ws],
            )
            self.assertIsNotNone(res, "Deleting inside mapped network drive must be denied as D-OUT")
            self.assertEqual(res["decision"], "deny", f"{res!r}")
            self.assertIn("D-OUT cmd#", res["reason"], f"{res!r}")
            self.assertEqual(
                z_calls,
                [],
                f"Zero lexists/realpath I/O allowed on mapped drive Z:, observed: {z_calls!r}",
            )

    def test_r1_11_cmd_redirection_sql_comments_and_ps_literal_comment_false_positives(self) -> None:
        failures: list[str] = []

        self._check_hit(
            failures,
            'cmd /c "type .env>out.txt"',
            self._eval_cmd('cmd /c "type .env>out.txt"'),
            "deny",
            "D-SECRET",
        )
        self._check_hit(
            failures,
            "psql -c 'DROP /*comment*/ TABLE tmp'",
            self._eval_cmd("psql -c 'DROP /*comment*/ TABLE tmp'"),
            "force_ask",
            "A-SQL",
        )

        for safe_cmd in (
            """echo '[IO.File]::ReadAllText(".env")'""",
            '# [IO.File]::ReadAllText(".env")',
        ):
            res = self._eval_cmd(safe_cmd)
            if res is not None:
                failures.append(f"{safe_cmd}: expected 0-byte passthrough, got {res!r}")

        self.assertEqual(failures, [], "R1 #11 failures:\n" + "\n".join(failures))


class TestReworkR1CompactAndInfraRegressions(IsolatedTestCase):
    """Regressions for Codex review #6-#9, #12-#16 (compact lifecycle, CI G7, worker fail-open)."""

    def setUp(self) -> None:
        super().setUp()
        self.stub_path = self.write_agy_stub(_R1_ACP_STUB, name="r1_acp_stub")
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

    def _create_sqlite_row(
        self,
        app_dir: str,
        cid: str,
        *,
        modified_ts: float,
        cwd: str | None = None,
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
                ) VALUES (?, ?, '', 2, ?, ?, 'CASCADE_RUN_STATUS_IDLE', 'CLI', '', '', '', 0, '', '', 0, 0, ?, 0, ?, X'', '')
                """,
                (
                    cid,
                    "R1 Test",
                    _iso_from_epoch(modified_ts),
                    json.dumps([ws_uri]),
                    _iso_from_epoch(modified_ts - 10.0),
                    app_dir,
                ),
            )
            conn.commit()
        return db_path

    def _make_enabled_channels(
        self,
        app_dir: str = "antigravity-cli",
        *,
        agy_ver: str = "1.5.30",
        ls_ver: str | None = None,
        host: str | None = None,
        verified_at: object = "2026-12-14T00:00:00Z",
        entry_app_dir: str | None = None,
    ) -> dict:
        ch = state_mod.default_channels()
        ch["channels"][app_dir] = {
            "channel": "acp",
            "appDir": app_dir if entry_app_dir is None else entry_app_dir,
            "storeRoot": os.path.join(self.gemini_dir, app_dir),
            "agyVersion": agy_ver,
            "lsVersion": ls_ver,
            "host": socket.gethostname() if host is None else host,
            "verifiedAt": verified_at,
            "verifiedConversation": "cid-verified",
            "baselineStepIndex": 1,
            "baselineFileSize": 128,
            "baselinePrefixSha256": "a" * 64,
            "verifiedStepIndex": 3,
            "verification": "baseline_delta_verified",
            "baselineConsumed": True,
            "expectedDeltaTypes": ["USER_INPUT", "CHECKPOINT"],
            "enabled": True,
        }
        return ch

    def test_r1_06_admin_enable_channel_requires_strict_one_time_baseline(self) -> None:
        env_v1 = self.make_env(STUB_AGY_VER="test-v1")
        env_v2 = self.make_env(STUB_AGY_VER="test-v2")

        # 1. Without baseline: historical reply + old CHECKPOINT must be REJECTED (no tail_checkpoint_verified)
        self._write_transcript(
            "antigravity-cli",
            "cid-no-base",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "old task"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "old reply"},
                {"step_index": 2, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        rc, out, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-no-base"],
            env_v1,
        )
        self.assertNotEqual(rc, 0, f"enable-channel without baseline must fail, got rc=0 out={out!r}")
        self.assertFalse(out.get("ok"), f"Expected ok=False without baseline, got {out!r}")
        ch_after = state_mod.load_channels(env_v1)
        self.assertNotEqual(
            ch_after.get("channels", {}).get("antigravity-cli", {}).get("enabled"),
            True,
            "Channel must not be enabled without baseline",
        )

        # 2. Valid one-time baseline: record -> append delta -> enable succeeds, second enable REJECTED (consumed)
        tx_once = self._write_transcript(
            "antigravity-cli",
            "cid-once",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        rc_b, out_b, _ = self._run_admin(
            ["record-baseline", "--app-dir", "antigravity-cli", "--cid", "cid-once"],
            env_v1,
        )
        self.assertEqual(rc_b, 0, f"record-baseline failed: {out_b!r}")
        self._append_transcript(
            tx_once,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        rc_e1, out_e1, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-once"],
            env_v1,
        )
        self.assertEqual(rc_e1, 0, f"First enable-channel with valid baseline must succeed: {out_e1!r}")

        rc_e2, out_e2, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-once"],
            env_v1,
        )
        self.assertNotEqual(
            rc_e2,
            0,
            f"Consumed baseline must not be reusable on second enable-channel, got rc=0 out={out_e2!r}",
        )

        # 3. Version change test-v1 -> test-v2 must reject old baseline / delta reuse
        tx_ver = self._write_transcript(
            "antigravity-cli",
            "cid-ver",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        rc_bv, out_bv, _ = self._run_admin(
            ["record-baseline", "--app-dir", "antigravity-cli", "--cid", "cid-ver"],
            env_v1,
        )
        self.assertEqual(rc_bv, 0, f"record-baseline v1 failed: {out_bv!r}")
        self._append_transcript(
            tx_ver,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        rc_ev2, out_ev2, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-ver"],
            env_v2,
        )
        self.assertNotEqual(
            rc_ev2,
            0,
            f"Baseline recorded under test-v1 must be rejected under test-v2, got rc=0 out={out_ev2!r}",
        )

        # 4. Cross-host baseline must be rejected
        tx_host = self._write_transcript(
            "antigravity-cli",
            "cid-host",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        with mock.patch("socket.gethostname", return_value="host-alpha"):
            rc_bh, _, _ = self._run_admin(
                ["record-baseline", "--app-dir", "antigravity-cli", "--cid", "cid-host"],
                env_v1,
            )
            self.assertEqual(rc_bh, 0)
        self._append_transcript(
            tx_host,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        with mock.patch("socket.gethostname", return_value="host-beta"):
            rc_eh, out_eh, _ = self._run_admin(
                ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-host"],
                env_v1,
            )
        self.assertNotEqual(
            rc_eh,
            0,
            f"Baseline recorded on host-alpha must be rejected on host-beta, got rc=0 out={out_eh!r}",
        )

        # 5. Cross-store (different AGC_GEMINI_DIR) baseline must be rejected
        alt_gemini = os.path.join(self.test_root, "alt_gemini")
        os.makedirs(alt_gemini, exist_ok=True)
        tx_store_a = self._write_transcript(
            "antigravity-cli",
            "cid-store",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        rc_bs, _, _ = self._run_admin(
            ["record-baseline", "--app-dir", "antigravity-cli", "--cid", "cid-store"],
            env_v1,
        )
        self.assertEqual(rc_bs, 0)
        self._append_transcript(
            tx_store_a,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
        )
        self._write_transcript(
            "antigravity-cli",
            "cid-store",
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                {"step_index": 3, "type": "CHECKPOINT", "status": "DONE"},
            ],
            gemini_dir=alt_gemini,
        )
        env_alt_store = self.make_env(STUB_AGY_VER="test-v1", AGC_GEMINI_DIR=alt_gemini)
        rc_es, out_es, _ = self._run_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-store"],
            env_alt_store,
        )
        self.assertNotEqual(
            rc_es,
            0,
            f"Baseline recorded under a different store root must be rejected, got rc=0 out={out_es!r}",
        )

    def test_r1_07_store_and_channels_strict_delta_validation(self) -> None:
        base_steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "initial baseline prompt"},
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": 300000,
                "cache_read_tokens": 150000,
            },
        ]
        scenarios = [
            ("cid-corrupt-delta", "delta_corrupt_line"),
            ("cid-unindexed-planner", "delta_unindexed_planner_then_checkpoint"),
            ("cid-replaced-longer", "delta_replace_longer_file"),
        ]
        failures: list[str] = []

        for cid, mode in scenarios:
            tx_path = self._write_transcript("antigravity-cli", cid, base_steps)
            base_size = os.path.getsize(tx_path)
            st = state_mod.default_state()
            state_mod.save_state(st, self.test_env)
            ch = self._make_enabled_channels("antigravity-cli", agy_ver="1.5.30")
            state_mod.save_channels(ch, self.test_env)
            self._create_sqlite_row("antigravity-cli", cid, modified_ts=time.time() - 1200.0)
            env = self.make_env(
                PLUGIN_ROOT=self.plugin_dir,
                STUB_MODE=mode,
                STUB_TX_PATH=tx_path,
                STUB_BASE_STEP="1",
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
                baseline_step_index=1,
                baseline_file_size=base_size,
                tokens=450000,
                environ=env,
            )
            key = state_mod.make_compacted_key("antigravity-cli", cid)
            rec_status = st.get("compacted", {}).get(key, {}).get("status")
            disabled = st.get("channelHealth", {}).get("acp", {}).get("disabled")
            if res.status != "unresolved" or rec_status != "unresolved" or disabled is not True:
                failures.append(
                    f"{mode}: expected unresolved+disabled, got res={res!r}, rec_status={rec_status!r}, disabled={disabled!r}"
                )

        self.assertEqual(failures, [], "R1 #7 failures:\n" + "\n".join(failures))

    def test_r1_08_worker_ttl_and_pre_prompt_recheck_during_load(self) -> None:
        now = 1_760_000_000.0
        base_steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "work"},
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": 450000,
                "cache_read_tokens": 0,
            },
        ]
        ch = self._make_enabled_channels("antigravity-cli", agy_ver="1.5.30")
        state_mod.save_channels(ch, self.test_env)
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")

        # 1. Expired job (> AGC_JOB_TTL_SEC = 600s, age = 601s) must be rejected by worker with 0 prompt calls
        cid_exp = "cid-expired-job"
        tx_exp = self._write_transcript("antigravity-cli", cid_exp, base_steps)
        self._create_sqlite_row("antigravity-cli", cid_exp, modified_ts=now - 60.0)
        prompt_log_exp = os.path.join(self.temp_dir, "prompt_exp.log")
        job_exp = os.path.join(state_mod.jobs_dir_path(self.test_env), f"{cid_exp}-1.json")
        state_mod.atomic_write_json(
            job_exp,
            {
                "cid": cid_exp,
                "storeRoot": store_root,
                "appDir": "antigravity-cli",
                "transcriptPath": tx_exp,
                "lastStepIndex": 1,
                "fileSize": os.path.getsize(tx_exp),
                "stopTs": now - 601.0,
                "tokens": 450000,
                "pluginRoot": self.plugin_dir,
            },
            environ=self.test_env,
        )
        os.utime(job_exp, (now - 601.0, now - 601.0))

        env_exp = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=tx_exp,
            STUB_BASE_STEP="1",
            STUB_PROMPT_LOG=prompt_log_exp,
            AGC_STOP_DELAY_SEC="0",
            AGC_JOB_TTL_SEC="600",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        rc_exp = worker.run_job(
            job_exp,
            environ=env_exp,
            now_fn=lambda: now,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(rc_exp, 0)
        exp_calls = _read_lines_if_exists(prompt_log_exp)
        self.assertEqual(
            len(exp_calls),
            0,
            f"Expired job (> AGC_JOB_TTL_SEC) must NOT invoke session/prompt, got {len(exp_calls)} calls",
        )

        # 2. New USER_INPUT appended during ACP session/load must abort BEFORE prompt_sent (0 prompt calls)
        cid_race = "cid-load-race"
        tx_race = self._write_transcript("antigravity-cli", cid_race, base_steps)
        db_path = os.path.join(store_root, "conversation_summaries.db")
        ws_uri = Path(self.workspace_dir).as_uri()
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            conn.execute(
                """
                INSERT INTO conversation_summaries (
                    conversation_id, title, preview, step_count, last_modified_time,
                    workspace_uris, status, source, project_id, agent_name,
                    parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                    not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                    app_data_dir, raw_summary, group_id
                ) VALUES (?, 'Race', '', 2, ?, ?, 'CASCADE_RUN_STATUS_IDLE', 'CLI', '', '', '', 0, '', '', 0, 0, ?, 0, 'antigravity-cli', X'', '')
                """,
                (
                    cid_race,
                    _iso_from_epoch(now - 60.0),
                    json.dumps([ws_uri]),
                    _iso_from_epoch(now - 70.0),
                ),
            )
            conn.commit()

        state_mod.save_state(state_mod.default_state(), self.test_env)
        prompt_log_race = os.path.join(self.temp_dir, "prompt_race.log")
        job_race = os.path.join(state_mod.jobs_dir_path(self.test_env), f"{cid_race}-1.json")
        race_size = os.path.getsize(tx_race)
        state_mod.atomic_write_json(
            job_race,
            {
                "cid": cid_race,
                "storeRoot": store_root,
                "appDir": "antigravity-cli",
                "transcriptPath": tx_race,
                "lastStepIndex": 1,
                "fileSize": race_size,
                "prefixSha256": store.compute_file_prefix_sha256(tx_race, race_size),
                "stopTs": now - 5.0,
                "tokens": 450000,
                "pluginRoot": self.plugin_dir,
            },
            environ=self.test_env,
        )

        env_race = self.make_env(
            STUB_MODE="append_user_during_load",
            STUB_TX_PATH=tx_race,
            STUB_BASE_STEP="1",
            STUB_PROMPT_LOG=prompt_log_race,
            AGC_STOP_DELAY_SEC="0",
            AGC_JOB_TTL_SEC="600",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        rc_race = worker.run_job(
            job_race,
            environ=env_race,
            now_fn=lambda: now,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(rc_race, 0)
        race_calls = _read_lines_if_exists(prompt_log_race)
        self.assertEqual(
            len(race_calls),
            0,
            f"User continuation during session/load must abort before prompt_sent (0 prompt calls), got {len(race_calls)}",
        )
        st_after = state_mod.load_state(self.test_env)
        self.assertIsNone(st_after.get("inFlight"))
        self.assertFalse(
            st_after.get("channelHealth", {}).get("acp", {}).get("disabled"),
            f"Aborting before prompt_sent must not disable channel: {st_after!r}",
        )

    def test_r1_09_state_pruning_resolved_cooldown_and_corrupt_channel_health(self) -> None:
        # 1. Pruning 200 newer pending_manual records must NOT erase an older ok record's dedup/cooldown
        st = state_mod.default_state()
        ok_key = state_mod.make_compacted_key("antigravity-cli", "cid-ok-keep")
        st["compacted"][ok_key] = {
            "cid": "cid-ok-keep",
            "appDir": "antigravity-cli",
            "lastStepIndex": 5,
            "attemptedAt": 1000.0,
            "tokensBefore": 200000,
            "channel": "acp",
            "status": "ok",
            "detail": "checkpoint_verified",
        }
        for i in range(200):
            pm_cid = f"cid-pm-{i:03d}"
            pm_key = state_mod.make_compacted_key("antigravity-cli", pm_cid)
            st["compacted"][pm_key] = {
                "cid": pm_cid,
                "appDir": "antigravity-cli",
                "lastStepIndex": 1,
                "attemptedAt": 2000.0 + i,
                "tokensBefore": 200000,
                "channel": "acp",
                "status": "pending_manual",
                "detail": "no_verification_record",
            }
        state_mod.save_state(st, self.test_env)
        reloaded = state_mod.load_state(self.test_env)
        self.assertTrue(
            ok_key in reloaded["compacted"],
            f"Pruning 200 pending_manual entries erased ok record ({len(reloaded['compacted'])} entries kept)",
        )
        blocked_same, _ = channels.is_dedup_or_cooldown_blocked(
            reloaded, "antigravity-cli", "cid-ok-keep", 5, now=5000.0, cooldown_sec=1800.0
        )
        blocked_cool, _ = channels.is_dedup_or_cooldown_blocked(
            reloaded, "antigravity-cli", "cid-ok-keep", 6, now=1050.0, cooldown_sec=1800.0
        )
        self.assertTrue(blocked_same, "Preserved ok record must keep same-step dedup")
        self.assertTrue(blocked_cool, "Preserved ok record must keep cooldown protection")

        # 2. unresolved -> admin resolve -> resolved: 1s later same step must still be blocked by dedup/cooldown
        now = 1_760_000_000.0
        st2 = state_mod.default_state()
        res_key = state_mod.make_compacted_key("antigravity-cli", "cid-resolved-check")
        st2["compacted"][res_key] = {
            "cid": "cid-resolved-check",
            "appDir": "antigravity-cli",
            "lastStepIndex": 7,
            "attemptedAt": now - 10.0,
            "tokensBefore": 300000,
            "channel": "acp",
            "status": "unresolved",
            "detail": "verify_failed:timeout",
        }
        st2["channelHealth"]["acp"]["disabled"] = True
        st2["channelHealth"]["acp"]["reason"] = "unresolved"
        state_mod.save_state(st2, self.test_env)

        rc_res, out_res, _ = self._run_admin(
            ["resolve", "--app-dir", "antigravity-cli", "--cid", "cid-resolved-check"],
            self.test_env,
        )
        self.assertEqual(rc_res, 0, f"resolve failed: {out_res!r}")
        reloaded2 = state_mod.load_state(self.test_env)
        self.assertEqual(reloaded2["compacted"][res_key]["status"], "resolved")
        blocked_res, reason_res = channels.is_dedup_or_cooldown_blocked(
            reloaded2,
            "antigravity-cli",
            "cid-resolved-check",
            7,
            now=now + 1.0,
            cooldown_sec=1800.0,
        )
        self.assertTrue(
            blocked_res,
            f"Resolved step must still be dedup/cooldown blocked 1s after resolve, got ({blocked_res}, {reason_res!r})",
        )

        # 3. Missing or empty channelHealth must NEVER be auto-populated as enabled (disabled=False)
        corrupt_health_payloads = [
            ("empty_channelHealth", {"version": 2, "compacted": {}, "inFlight": None, "channelHealth": {}}),
            (
                "missing_disabled_key",
                {"version": 2, "compacted": {}, "inFlight": None, "channelHealth": {"acp": {}}},
            ),
            ("missing_channelHealth", {"version": 2, "compacted": {}, "inFlight": None}),
        ]
        st_path = state_mod.state_file_path(self.test_env)
        for label, raw_state in corrupt_health_payloads:
            with open(st_path, "w", encoding="utf-8") as sf:
                json.dump(raw_state, sf)
            try:
                loaded_bad = state_mod.load_state(self.test_env)
            except state_mod.StateCorruptError:
                continue  # Treated as corrupt incident -> safe
            self.assertIs(
                loaded_bad.get("channelHealth", {}).get("acp", {}).get("disabled"),
                True,
                f"{label}: corrupt/missing channelHealth must not auto-populate disabled=False, got {loaded_bad!r}",
            )

    def test_r1_12_channels_deadline_pre_send_and_blocking_stdin(self) -> None:
        # 1a. Already-expired deadline on AcpClient.request must raise AcpTimeoutError WITHOUT calling _send_json
        client_exp = channels.AcpClient(
            self.stub_path,
            self.gemini_dir,
            "antigravity-cli",
            self.workspace_dir,
            environ=self.test_env,
        )
        with mock.patch.object(client_exp, "_send_json") as m_send:
            with self.assertRaises(channels.AcpTimeoutError):
                client_exp.initialize(deadline=time.monotonic() - 1.0)
            self.assertEqual(
                m_send.call_count,
                0,
                "Expired deadline must fail before calling _send_json",
            )

        # 1b. Deadline expires right after session/load -> must stay pre_prompt (NOT prompt_sent / unresolved)
        tx_path = self._write_transcript(
            "antigravity-cli",
            "cid-deadline-pre",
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
        prompt_log = os.path.join(self.temp_dir, "deadline_prompt.log")
        env = self.make_env(
            PLUGIN_ROOT=self.plugin_dir,
            STUB_MODE="ok",
            STUB_TX_PATH=tx_path,
            STUB_BASE_STEP="1",
            STUB_PROMPT_LOG=prompt_log,
            AGC_COMPACT_TIMEOUT_SEC="0.25",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="0.5",
        )
        st = state_mod.default_state()
        state_mod.save_state(st, self.test_env)
        ch = self._make_enabled_channels("antigravity-cli", agy_ver="1.5.30")
        state_mod.save_channels(ch, self.test_env)
        self._create_sqlite_row("antigravity-cli", "cid-deadline-pre", modified_ts=time.time() - 1200.0)
        orig_session_load = channels.AcpClient.session_load

        def slow_after_load(self_client, cid_arg, cwd_arg, deadline_arg):
            res_load = orig_session_load(self_client, cid_arg, cwd_arg, deadline_arg)
            time.sleep(0.35)
            return res_load

        with mock.patch.object(channels.AcpClient, "session_load", autospec=True, side_effect=slow_after_load):
            tx_res = channels._execute_compaction_transaction(
                state=st,
                channels_data=ch,
                app_dir="antigravity-cli",
                store_channel="acp",
                cid="cid-deadline-pre",
                cwd=self.workspace_dir,
                transcript_path=tx_path,
                baseline_step_index=1,
                baseline_file_size=os.path.getsize(tx_path),
                tokens=450000,
                environ=env,
            )

        key = state_mod.make_compacted_key("antigravity-cli", "cid-deadline-pre")
        prompt_calls = _read_lines_if_exists(prompt_log)
        self.assertEqual(len(prompt_calls), 0, "Expired deadline before prompt must send 0 prompts")
        self.assertEqual(
            tx_res.status,
            "error",
            f"Expired deadline before prompt must remain pre_prompt error (not unresolved), got {tx_res!r}",
        )
        self.assertTrue(tx_res.reason.startswith("pre_prompt:"), f"Unexpected reason: {tx_res!r}")
        self.assertEqual(st["compacted"][key]["status"], "error")
        self.assertFalse(st["channelHealth"]["acp"]["disabled"])

        # 2. Blocking stdin.write must respect unified deadline instead of hanging
        unblock_evt = threading.Event()

        class _BlockingStdin:
            def write(self, _data: bytes) -> int:
                unblock_evt.wait(timeout=3.0)
                return len(_data)

            def flush(self) -> None:
                pass

            def close(self) -> None:
                unblock_evt.set()

        class _FakeProc:
            pid = -1
            stdin = _BlockingStdin()
            stdout = None
            stderr = None

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        client_blk = channels.AcpClient(
            self.stub_path,
            self.gemini_dir,
            "antigravity-cli",
            self.workspace_dir,
            environ=self.test_env,
        )
        client_blk._proc = _FakeProc()  # type: ignore[assignment]
        t0 = time.monotonic()
        try:
            with self.assertRaises(channels.AcpTimeoutError):
                client_blk.initialize(deadline=t0 + 0.2)
            elapsed = time.monotonic() - t0
            self.assertLess(
                elapsed,
                1.2,
                f"Blocking stdin.write ignored unified 0.2s deadline and blocked for {elapsed:.2f}s",
            )
        finally:
            unblock_evt.set()
            client_blk.close()

    def test_r1_13_channels_and_admin_error_sanitization(self) -> None:
        base_steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "work"},
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": 450000,
                "cache_read_tokens": 0,
            },
        ]
        ch = self._make_enabled_channels("antigravity-cli", agy_ver="1.5.30")
        state_mod.save_channels(ch, self.test_env)

        # Case A: pre_prompt error during session/load with FAKE_SENTINEL_BETA (-32088)
        tx_load = self._write_transcript("antigravity-cli", "cid-err-load", base_steps)
        self._create_sqlite_row("antigravity-cli", "cid-err-load", modified_ts=time.time() - 1200.0)
        st = state_mod.default_state()
        state_mod.save_state(st, self.test_env)
        env_load = self.make_env(
            PLUGIN_ROOT=self.plugin_dir,
            STUB_MODE="load_error_sentinel",
            STUB_TX_PATH=tx_load,
            STUB_BASE_STEP="1",
            AGC_COMPACT_TIMEOUT_SEC="5.0",
        )
        channels._execute_compaction_transaction(
            state=st,
            channels_data=ch,
            app_dir="antigravity-cli",
            store_channel="acp",
            cid="cid-err-load",
            cwd=self.workspace_dir,
            transcript_path=tx_load,
            baseline_step_index=1,
            baseline_file_size=os.path.getsize(tx_load),
            tokens=450000,
            environ=env_load,
        )
        load_key = state_mod.make_compacted_key("antigravity-cli", "cid-err-load")
        load_detail = str(st["compacted"][load_key].get("detail", ""))
        self.assertNotIn("FAKE_SENTINEL", load_detail, f"Sensitive RPC text leaked into detail: {load_detail!r}")
        self.assertIn("-32088", load_detail, f"Numeric RPC code should be preserved in detail: {load_detail!r}")

        # Case B: prompt_sent error during session/prompt with FAKE_SENTINEL_ALPHA (-32099)
        tx_prompt = self._write_transcript("antigravity-cli", "cid-err-prompt", base_steps)
        self._create_sqlite_row("antigravity-cli", "cid-err-prompt", modified_ts=time.time() - 1200.0)
        env_prompt = self.make_env(
            PLUGIN_ROOT=self.plugin_dir,
            STUB_MODE="prompt_error_sentinel",
            STUB_TX_PATH=tx_prompt,
            STUB_BASE_STEP="1",
            AGC_COMPACT_TIMEOUT_SEC="5.0",
        )
        channels._execute_compaction_transaction(
            state=st,
            channels_data=ch,
            app_dir="antigravity-cli",
            store_channel="acp",
            cid="cid-err-prompt",
            cwd=self.workspace_dir,
            transcript_path=tx_prompt,
            baseline_step_index=1,
            baseline_file_size=os.path.getsize(tx_prompt),
            tokens=450000,
            environ=env_prompt,
        )

        st_path = state_mod.state_file_path(self.test_env)
        with open(st_path, "r", encoding="utf-8") as sf:
            raw_state_text = sf.read()
        self.assertNotIn("FAKE_SENTINEL", raw_state_text, "FAKE_SENTINEL leaked into state.json")

        prompt_key = state_mod.make_compacted_key("antigravity-cli", "cid-err-prompt")
        prompt_detail = str(st["compacted"][prompt_key].get("detail", ""))
        health_reason = str(st["channelHealth"]["acp"].get("reason", ""))
        self.assertNotIn("FAKE_SENTINEL", prompt_detail)
        self.assertNotIn("FAKE_SENTINEL", health_reason)
        self.assertIn("-32099", prompt_detail, f"Numeric RPC code should be preserved: {prompt_detail!r}")

        rc_st, out_st, raw_st = self._run_admin(
            ["status", "--plugin-root", self.plugin_dir],
            self.test_env,
        )
        self.assertEqual(rc_st, 0)
        self.assertTrue(out_st.get("ok"))
        self.assertNotIn("FAKE_SENTINEL", raw_st, "FAKE_SENTINEL leaked into admin.py status output")

    def test_r1_14_ls_version_prod_env_ignore_and_channels_binding_validation(self) -> None:
        # 1. Outside AGC_TEST_MODE=1, static AGC_LS_VERSION env override must be ignored
        #    (LOCALAPPDATA points to empty isolated self.localappdata, never touching host dirs)
        non_test_env = self.make_env(AGC_TEST_MODE="0", AGC_LS_VERSION="9.9.9")
        self.assertIsNone(
            discover.get_desktop_ls_version(non_test_env),
            "Non-test mode must ignore static AGC_LS_VERSION environment variable",
        )
        self.assertEqual(
            discover.get_desktop_ls_version(self.make_env(AGC_LS_VERSION="9.9.9")),
            "9.9.9",
            "AGC_TEST_MODE=1 should still allow AGC_LS_VERSION override for isolated tests",
        )

        # 1b. Non-test PE lookup in ProgramFiles must be case-insensitive (dict(os.environ) uses PROGRAMFILES)
        fake_pf = os.path.join(self.temp_dir, "fake_pf")
        fake_ls_dir = os.path.join(fake_pf, "Antigravity", "resources", "bin")
        os.makedirs(fake_ls_dir, exist_ok=True)
        fake_exe = os.path.join(fake_ls_dir, "language_server.exe")
        shutil.copy2(sys.executable, fake_exe)
        expected_pe_ver = discover.read_pe_file_version(fake_exe)
        self.assertTrue(expected_pe_ver, "Expected sys.executable copy to expose readable PE version")
        env_upper_pf = {
            "AGC_TEST_MODE": "0",
            "LOCALAPPDATA": self.localappdata,
            "PROGRAMFILES": fake_pf,
        }
        self.assertEqual(
            discover.get_desktop_ls_version(env_upper_pf),
            expected_pe_ver,
            "get_desktop_ls_version must match uppercase PROGRAMFILES key from dict(os.environ)",
        )

        # 2. Desktop antigravity stays pending_manual when lsVersion cannot be confirmed
        st = state_mod.default_state()
        ch_desktop = self._make_enabled_channels(
            "antigravity",
            agy_ver="1.5.30",
            ls_ver="9.9.9",
        )
        eff_desk, reason_desk, _ = channels.resolve_channel_eligibility(
            "antigravity",
            "acp",
            st,
            ch_desktop,
            non_test_env,
        )
        self.assertEqual(
            eff_desk,
            "pending_manual",
            f"Desktop channel without confirmed lsVersion must remain pending_manual, got {eff_desk!r} ({reason_desk!r})",
        )

        # 3. channels.json binding checks: host mismatch, appDir mismatch, invalid verifiedAt -> pending_manual
        good_ch = self._make_enabled_channels("antigravity-cli", agy_ver="1.5.30")
        eff_ok, _, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st, good_ch, self.test_env
        )
        self.assertEqual(eff_ok, "acp")

        bad_variants = [
            ("host_mismatch", self._make_enabled_channels("antigravity-cli", host="wrong-host-name-xyz")),
            ("appDir_mismatch", self._make_enabled_channels("antigravity-cli", entry_app_dir="antigravity-ide")),
            ("invalid_verifiedAt_str", self._make_enabled_channels("antigravity-cli", verified_at="not-a-timestamp")),
            ("invalid_verifiedAt_int", self._make_enabled_channels("antigravity-cli", verified_at=12345)),
        ]
        failures: list[str] = []
        for label, bad_ch in bad_variants:
            eff, reason, _ = channels.resolve_channel_eligibility(
                "antigravity-cli", "acp", st, bad_ch, self.test_env
            )
            if eff != "pending_manual":
                failures.append(f"{label}: expected pending_manual, got {eff!r} ({reason!r})")
        self.assertEqual(failures, [], "R1 #14 binding validation failures:\n" + "\n".join(failures))

    def test_r1_15_ci_g7_residue_scan_exits_zero_on_clean_repo(self) -> None:
        ci_yml = os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml")
        g7_script = _extract_g7_run_script(ci_yml)
        self.assertIn("git grep", g7_script)

        # Use REPO_ROOT read-only if git worktree metadata is reachable; otherwise mirror
        # production paths into an isolated temp git index (never modifying REPO_ROOT git state).
        probe = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(self.test_env),
            timeout=10.0,
            check=False,
        )
        temp_repo_dir: str | None = None
        if probe.returncode == 0:
            run_cwd = REPO_ROOT
        else:
            temp_repo_dir = os.path.join(self.temp_dir, "g7_clean_repo")
            os.makedirs(temp_repo_dir, exist_ok=True)
            for rel_dir in ("agc", "hooks", "bin", "scripts"):
                src = os.path.join(REPO_ROOT, rel_dir)
                dst = os.path.join(temp_repo_dir, rel_dir)
                shutil.copytree(
                    src,
                    dst,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
                )
            for rel_file in ("plugin.json", "hooks.json"):
                shutil.copy2(os.path.join(REPO_ROOT, rel_file), os.path.join(temp_repo_dir, rel_file))
            subprocess.run(
                ["git", "init", "-q"],
                cwd=temp_repo_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(self.test_env),
                timeout=10.0,
                check=True,
            )
            subprocess.run(
                ["git", "add", "agc", "hooks", "bin", "scripts", "plugin.json", "hooks.json"],
                cwd=temp_repo_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(self.test_env),
                timeout=15.0,
                check=True,
            )
            run_cwd = temp_repo_dir

        # Execute with exact GitHub Actions `shell: pwsh` exit-code propagation semantics
        ps_file = os.path.join(self.temp_dir, "g7_ci_step.ps1")
        wrapped_ps = (
            "$ErrorActionPreference = 'stop'\n"
            + g7_script
            + "\nif ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) { exit $LASTEXITCODE }\n"
        )
        with open(ps_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(wrapped_ps)

        try:
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-Command", f'. "{ps_file}"'],
                cwd=run_cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(self.test_env),
                timeout=20.0,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                (
                    f"CI G7 Production residue scan exited {proc.returncode} on clean repo "
                    f"(stdout={proc.stdout.decode('utf-8', 'replace')!r}, "
                    f"stderr={proc.stderr.decode('utf-8', 'replace')!r})"
                ),
            )
        finally:
            if temp_repo_dir is not None:
                _rmtree_readonly_safe(temp_repo_dir)

    def test_r1_16_worker_standalone_failopen_when_agc_unimportable(self) -> None:
        src_worker = os.path.join(REPO_ROOT, "agc", "compact", "worker.py")
        dummy_job = os.path.join(self.temp_dir, "dummy_job.json")
        with open(dummy_job, "w", encoding="utf-8") as f:
            json.dump({"cid": "c-failopen"}, f)

        # Case 1: orphan worker.py copied into isolated temp dir with no agc package at all
        orphan_dir = os.path.join(self.temp_dir, "orphan_worker_dir")
        os.makedirs(orphan_dir, exist_ok=True)
        orphan_worker = os.path.join(orphan_dir, "worker.py")
        shutil.copy2(src_worker, orphan_worker)

        # Case 2: broken agc/__init__.py raising ImportError
        broken_root = os.path.join(self.temp_dir, "broken_worker_pkg")
        broken_compact = os.path.join(broken_root, "agc", "compact")
        os.makedirs(broken_compact, exist_ok=True)
        with open(os.path.join(broken_root, "agc", "__init__.py"), "w", encoding="utf-8") as f:
            f.write('raise ImportError("simulated broken agc package")\n')
        broken_worker = os.path.join(broken_compact, "worker.py")
        shutil.copy2(src_worker, broken_worker)

        for label, script_path in (("missing_agc", orphan_worker), ("broken_agc", broken_worker)):
            proc = subprocess.run(
                [sys.executable, "-I", "-B", script_path, "--job", dummy_job],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.temp_dir,
                env=dict(self.test_env),
                timeout=10.0,
                check=False,
            )
            stderr_text = proc.stderr.decode("utf-8", "replace")
            self.assertEqual(
                proc.returncode,
                0,
                f"{label}: worker.py must fail-open with exit 0 when agc is unimportable, got rc={proc.returncode}, stderr={stderr_text!r}",
            )
            self.assertNotIn(
                "traceback",
                stderr_text.lower(),
                f"{label}: worker.py must not emit traceback on stderr, got {stderr_text!r}",
            )


if __name__ == "__main__":
    unittest.main()
