"""End-to-end fail-open verification tests covering DEVELOPMENT_PLAN §4 and §5.2."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest
from unittest import mock

from agc.compact import enabled, scan, spawn, state as state_mod, stop_hook, store, worker
from agc.guard import engine as guard_engine
from tests._helpers import IsolatedTestCase, REPO_ROOT, run_hook

_PRE_TOOL_SCRIPT = os.path.join(REPO_ROOT, "hooks", "pre_tool.py")
_STOP_SCRIPT = os.path.join(REPO_ROOT, "hooks", "stop.py")
_SCAN_SCRIPT = os.path.join(REPO_ROOT, "bin", "agc-idle-scan.py")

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


def _parse_json_objects(raw: str) -> list[object]:
    """Decode every top-level JSON value present in stdout."""
    decoder = json.JSONDecoder()
    objs: list[object] = []
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, end = decoder.raw_decode(raw, idx)
        objs.append(obj)
        idx = end
    return objs


class TestFailOpenE2E(IsolatedTestCase):
    def _setup_installed_plugin_dir(self) -> str:
        plugin_dir = os.path.join(self.gemini_dir, "config", "plugins", "agy-guard-compact")
        os.makedirs(plugin_dir, exist_ok=True)
        with open(os.path.join(plugin_dir, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)
        return plugin_dir

    def test_import_error_in_isolated_copy_for_both_hooks(self) -> None:
        # 1. Isolated copy with a broken agc package explicitly raising ImportError
        broken_root = os.path.join(self.temp_dir, "broken_plugin_import_err")
        broken_hooks = os.path.join(broken_root, "hooks")
        broken_agc = os.path.join(broken_root, "agc")
        os.makedirs(broken_hooks, exist_ok=True)
        os.makedirs(broken_agc, exist_ok=True)

        shutil.copy2(_PRE_TOOL_SCRIPT, os.path.join(broken_hooks, "pre_tool.py"))
        shutil.copy2(_STOP_SCRIPT, os.path.join(broken_hooks, "stop.py"))
        with open(os.path.join(broken_agc, "__init__.py"), "w", encoding="utf-8") as f:
            f.write('raise ImportError("simulated broken agc package")\n')

        # 2. Also test completely missing agc directory (ModuleNotFoundError)
        missing_root = os.path.join(self.temp_dir, "broken_plugin_missing_agc")
        missing_hooks = os.path.join(missing_root, "hooks")
        os.makedirs(missing_hooks, exist_ok=True)
        shutil.copy2(_PRE_TOOL_SCRIPT, os.path.join(missing_hooks, "pre_tool.py"))
        shutil.copy2(_STOP_SCRIPT, os.path.join(missing_hooks, "stop.py"))

        pre_payload = {
            "toolName": "run_command",
            "toolInput": {"CommandLine": r"Remove-Item -Recurse C:\Windows"},
            "cwd": self.workspace_dir,
            "workspacePaths": [self.workspace_dir],
        }
        stop_payload = {
            "hookEventName": "Stop",
            "conversationId": "cid-import-err",
            "parentConversationId": "",
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": True,
            "continuationActive": False,
            "lastUserInput": "done",
            "transcriptPath": os.path.join(self.temp_dir, "tx.jsonl"),
        }

        for root in (broken_root, missing_root):
            pre_script = os.path.join(root, "hooks", "pre_tool.py")
            stop_script = os.path.join(root, "hooks", "stop.py")

            proc_pre = run_hook(pre_script, pre_payload, cwd=self.temp_dir, env=self.test_env)
            self.assertEqual(proc_pre.returncode, 0)
            self.assertEqual(proc_pre.stdout, "", f"Expected 0 bytes stdout for {pre_script}")
            self.assertEqual(proc_pre.stderr, "")

            proc_stop = run_hook(stop_script, stop_payload, cwd=self.temp_dir, env=self.test_env)
            self.assertEqual(proc_stop.returncode, 0)
            self.assertEqual(proc_stop.stderr, "")
            objs = _parse_json_objects(proc_stop.stdout)
            self.assertEqual(objs, [{}])
            self.assertNotIn("decision", proc_stop.stdout)

    def test_readonly_sqlite_exclusive_lock_skips_without_crash(self) -> None:
        plugin_dir = self._setup_installed_plugin_dir()
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        db_path = os.path.join(store_root, "conversation_summaries.db")
        os.makedirs(store_root, exist_ok=True)

        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            conn.execute(_CREATE_TABLE_SQL)
            conn.execute(
                """
                INSERT INTO conversation_summaries (
                    conversation_id, title, preview, step_count, last_modified_time,
                    workspace_uris, status, source, project_id, agent_name,
                    parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                    not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                    app_data_dir, raw_summary, group_id
                ) VALUES (
                    'cid-locked', 'Locked', '', 2, '2026-12-13T18:00:00.0000000+00:00',
                    '[]', 'CASCADE_RUN_STATUS_IDLE', 'CLI', '', '', '', 0, '', '', 0, 0,
                    '2026-12-13T17:59:00+00:00', 0, 'antigravity-cli', X'', ''
                )
                """
            )
            conn.commit()

        # Hold a genuine cross-process EXCLUSIVE lock in a child process
        ready_flag = os.path.join(self.temp_dir, "sqlite_locked.flag")
        locker_code = (
            "import sqlite3, sys, time\n"
            f"conn = sqlite3.connect({db_path!r}, isolation_level=None)\n"
            "conn.execute('BEGIN EXCLUSIVE')\n"
            f"with open({ready_flag!r}, 'w', encoding='utf-8') as f: f.write('locked')\n"
            "try:\n"
            "    time.sleep(30)\n"
            "finally:\n"
            "    conn.rollback()\n"
            "    conn.close()\n"
        )
        holder = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", locker_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(self.test_env),
        )
        try:
            deadline = time.monotonic() + 5.0
            while not os.path.isfile(ready_flag) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(os.path.isfile(ready_flag), "SQLite exclusive lock holder failed to start")

            # Confirm the exclusive lock genuinely blocks a raw read-only query
            with contextlib.closing(store._open_readonly_sqlite(db_path, timeout=0.05)) as probe:
                with self.assertRaises(sqlite3.OperationalError):
                    probe.execute("SELECT COUNT(*) FROM conversation_summaries").fetchall()

            # store.query_store_candidates & get_conversation_row must fail-open and skip
            from agc.compact.discover import StoreInfo

            st_info = StoreInfo(
                store_root=store_root,
                app_dir="antigravity-cli",
                db_path=db_path,
                channel="acp",
            )
            rows = store.query_store_candidates(st_info, timeout=0.1, environ=self.test_env)
            self.assertEqual(rows, [])
            single = store.get_conversation_row(
                db_path, "antigravity-cli", store_root, "cid-locked", timeout=0.1, environ=self.test_env
            )
            self.assertIsNone(single)

            # scan.main and bin/agc-idle-scan.py must skip cleanly and exit 0
            rc = scan.main(["--plugin-root", plugin_dir], environ=self.test_env)
            self.assertEqual(rc, 0)

            proc_scan = subprocess.run(
                [sys.executable, "-I", "-B", _SCAN_SCRIPT, "--plugin-root", plugin_dir],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.temp_dir,
                env=dict(self.test_env),
                timeout=15.0,
                check=False,
            )
            self.assertEqual(proc_scan.returncode, 0)
        finally:
            holder.kill()
            holder.wait(timeout=5.0)
            if holder.stdout:
                holder.stdout.close()
            if holder.stderr:
                holder.stderr.close()

    def test_corrupt_config_json_skips_logs_and_exits_zero(self) -> None:
        plugin_dir = self._setup_installed_plugin_dir()
        cfg_path = os.path.join(self.gemini_dir, "config", "config.json")
        os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
        log_path = os.path.join(self.state_dir, "logs", "agc.log")

        bad_configs = [
            ("{not valid json", "config_invalid"),
            (json.dumps({"plugins": {"agy-guard-compact": {"enabled": "true"}}}), "config_invalid_enabled_type"),
            (json.dumps({"plugins": {"agy-guard-compact": {"enabled": 1}}}), "config_invalid_enabled_type"),
        ]

        for raw_cfg, expected_reason in bad_configs:
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(raw_cfg)

            ok, reason = enabled.is_compact_enabled(plugin_root=plugin_dir, environ=self.test_env)
            self.assertFalse(ok)
            self.assertEqual(reason, expected_reason)

            # scan must skip cleanly and exit 0
            rc = scan.main(["--plugin-root", plugin_dir], environ=self.test_env)
            self.assertEqual(rc, 0)

            # Subprocess bin/agc-idle-scan.py must exit 0
            proc_scan = subprocess.run(
                [sys.executable, "-I", "-B", _SCAN_SCRIPT, "--plugin-root", plugin_dir],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.temp_dir,
                env=dict(self.test_env),
                timeout=10.0,
                check=False,
            )
            self.assertEqual(proc_scan.returncode, 0)

            # Stop hook still exits 0 and emits '{}'
            proc_stop = run_hook(_STOP_SCRIPT, {"conversationId": "c-cfg"}, cwd=self.temp_dir, env=self.test_env)
            self.assertEqual(proc_stop.returncode, 0)
            self.assertEqual(_parse_json_objects(proc_stop.stdout), [{}])
            self.assertEqual(proc_stop.stderr, "")

        # Verify enabled.py logged warning to agc.log
        self.assertTrue(os.path.isfile(log_path), "Expected corrupt config.json to be logged")
        with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
            log_text = lf.read()
        self.assertIn("config.json", log_text)

    def test_corrupt_state_json_disables_all_channels_without_rebuilding(self) -> None:
        plugin_dir = self._setup_installed_plugin_dir()

        def _seed_two_enabled_channels_and_corrupt_state(corrupt_text: str) -> str:
            ch = state_mod.default_channels()
            for app_dir in ("antigravity-cli", "antigravity"):
                ch["channels"][app_dir] = {
                    "channel": "acp",
                    "appDir": app_dir,
                    "agyVersion": "1.5.30",
                    "lsVersion": "2.40.0" if app_dir == "antigravity" else None,
                    "host": "TEST",
                    "verifiedAt": "2026-12-14T00:00:00Z",
                    "verifiedConversation": "m1",
                    "expectedDeltaTypes": ["USER_INPUT", "CHECKPOINT"],
                    "enabled": True,
                }
            state_mod.save_channels(ch, self.test_env)
            st_path = state_mod.state_file_path(self.test_env)
            with open(st_path, "w", encoding="utf-8") as sf:
                sf.write(corrupt_text)
            return st_path

        # 1. Scan encountering corrupt state.json -> exit 0, no rebuild, all channels disabled
        corrupt_raw = "{corrupt-state-do-not-rebuild"
        st_path = _seed_two_enabled_channels_and_corrupt_state(corrupt_raw)

        proc_scan = subprocess.run(
            [sys.executable, "-I", "-B", _SCAN_SCRIPT, "--plugin-root", plugin_dir],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.temp_dir,
            env=dict(self.test_env),
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc_scan.returncode, 0)
        with open(st_path, "r", encoding="utf-8") as sf:
            self.assertEqual(sf.read(), corrupt_raw, "Corrupt state.json must NOT be silently rebuilt")

        ch_after = state_mod.load_channels(self.test_env)
        for app_dir in ("antigravity-cli", "antigravity"):
            self.assertFalse(ch_after["channels"][app_dir]["enabled"])
            self.assertEqual(ch_after["channels"][app_dir].get("disabledReason"), "state_corrupt")

        # 2. Worker encountering corrupt state.json -> exit 0, no rebuild, all channels disabled
        corrupt_schema = '{"version": 999, "compacted": "bad"}'
        st_path = _seed_two_enabled_channels_and_corrupt_state(corrupt_schema)
        job_path = os.path.join(state_mod.jobs_dir_path(self.test_env), "cid-corrupt-1.json")
        state_mod.atomic_write_json(
            job_path,
            {
                "cid": "cid-corrupt",
                "storeRoot": os.path.join(self.gemini_dir, "antigravity-cli"),
                "appDir": "antigravity-cli",
                "transcriptPath": os.path.join(self.temp_dir, "tx.jsonl"),
                "lastStepIndex": 1,
                "fileSize": 100,
                "stopTs": time.time(),
                "tokens": 500000,
                "pluginRoot": plugin_dir,
            },
            environ=self.test_env,
        )
        rc_worker = worker.run_job(
            job_path,
            environ=self.make_env(AGC_STOP_DELAY_SEC="0"),
            sleep_fn=lambda _: None,
        )
        self.assertEqual(rc_worker, 0)
        with open(st_path, "r", encoding="utf-8") as sf:
            self.assertEqual(sf.read(), corrupt_schema)
        ch_after_w = state_mod.load_channels(self.test_env)
        for app_dir in ("antigravity-cli", "antigravity"):
            self.assertFalse(ch_after_w["channels"][app_dir]["enabled"])
            self.assertEqual(ch_after_w["channels"][app_dir].get("disabledReason"), "state_corrupt")

    def test_no_pythonw_fallback_flags_and_stop_hook_fast_return(self) -> None:
        # 1. Direct verification: directory without pythonw.exe -> find_pythonw returns None,
        #    spawn_worker falls back to python.exe with CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        #    and NEVER DETACHED_PROCESS.
        fake_py_dir = os.path.join(self.temp_dir, "no_pythonw_bin")
        os.makedirs(fake_py_dir, exist_ok=True)
        fake_py_exe = os.path.join(fake_py_dir, "python.exe")
        with open(fake_py_exe, "wb") as f:
            f.write(b"")
        self.assertIsNone(spawn.find_pythonw(fake_py_exe))

        fake_proc = mock.MagicMock()
        fake_proc.pid = 9999
        fake_job = os.path.join(self.state_dir, "jobs", "fallback.json")
        with mock.patch("subprocess.Popen", return_value=fake_proc) as m_popen:
            res = spawn.spawn_worker(
                fake_job,
                plugin_root=REPO_ROOT,
                environ=self.test_env,
                python_exe=fake_py_exe,
            )
            self.assertFalse(res.used_pythonw)
            self.assertEqual(
                res.creationflags,
                spawn.CREATE_NO_WINDOW | spawn.CREATE_NEW_PROCESS_GROUP,
            )
            self.assertEqual(res.creationflags & spawn.DETACHED_PROCESS, 0)
            self.assertEqual(res.creationflags & spawn.CREATE_BREAKAWAY_FROM_JOB, 0)
            _, kwargs = m_popen.call_args
            self.assertEqual(kwargs["creationflags"], spawn.CREATE_NO_WINDOW | spawn.CREATE_NEW_PROCESS_GROUP)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertTrue(kwargs["close_fds"])

        # 2. E2E subprocess: force find_pythonw -> None inside Stop hook invocation,
        #    verify Stop hook returns '{}' quickly (< 1.5s) with empty stderr and fallback worker runs!
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        tx_path = store.transcript_path_for(store_root, "cid-nopyw")
        os.makedirs(os.path.dirname(tx_path), exist_ok=True)
        with open(tx_path, "w", encoding="utf-8", newline="\n") as tf:
            tf.write(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "work"}) + "\n")
            tf.write(
                json.dumps(
                    {
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "input_tokens": 450000,
                        "cache_read_tokens": 0,
                    }
                )
                + "\n"
            )

        stop_payload = json.dumps(
            {
                "hookEventName": "Stop",
                "conversationId": "cid-nopyw",
                "parentConversationId": "",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
                "continuationActive": False,
                "lastUserInput": "work",
                "transcriptPath": tx_path,
            }
        ).encode("utf-8")

        runner_code = (
            "import os, sys\n"
            f"sys.path.insert(0, {REPO_ROOT!r})\n"
            "from agc.compact import spawn\n"
            "spawn.find_pythonw = lambda python_exe=None: None\n"
            "from hooks import stop as stop_entry\n"
            "raise SystemExit(stop_entry.main())\n"
        )
        run_env = self.make_env(
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_STOP_DELAY_SEC="0.5",
            PLUGIN_ROOT=REPO_ROOT,
        )
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-c", runner_code],
            input=stop_payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.temp_dir,
            env=run_env,
            timeout=5.0,
            check=False,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stderr, b"")
        stdout_text = proc.stdout.decode("utf-8", "strict")
        self.assertEqual(_parse_json_objects(stdout_text), [{}])
        self.assertNotIn("decision", stdout_text)
        self.assertLess(elapsed, 1.5, f"Stop hook took too long without pythonw: {elapsed:.2f}s")

        # Wait briefly so the fallback python.exe worker finishes consuming the job before tearDown cleanup
        jobs_dir = state_mod.jobs_dir_path(run_env)
        deadline = time.monotonic() + 4.0
        consumed: list[str] = []
        while time.monotonic() < deadline:
            if os.path.isdir(jobs_dir):
                consumed = [f for f in os.listdir(jobs_dir) if f.endswith(".consumed")]
                if consumed:
                    break
            time.sleep(0.1)
        self.assertTrue(consumed, "Fallback python.exe worker did not consume Stop job")

    def test_malformed_empty_non_utf8_oversized_stdin_both_hooks(self) -> None:
        bad_inputs: list[tuple[str, bytes]] = [
            ("empty", b""),
            ("whitespace", b"   \r\n\t  "),
            ("malformed_json", b"{not: valid json"),
            ("truncated_json", b'{"toolName": "run_command"'),
            ("non_utf8_raw", b"\xff\xfe\x80\x81\xc0\xaf"),
            ("non_utf8_embedded", b'{"toolName":"run_command","toolInput":{"CommandLine":"\xff\xfe"}}'),
            ("json_list", b"[1, 2, 3]"),
            ("json_null", b"null"),
            ("json_int", b"42"),
            ("json_string", b'"hello"'),
            ("oversized_gt_8mib", b"{" + (b" " * (8 * 1024 * 1024 + 64)) + b"}"),
        ]

        for label, raw_bytes in bad_inputs:
            # PreToolUse: exit 0, strictly 0 bytes stdout (0 JSON objects), empty stderr
            p_pre = run_hook(_PRE_TOOL_SCRIPT, raw_bytes, cwd=self.temp_dir, env=self.test_env)
            self.assertEqual(p_pre.returncode, 0, f"pre_tool failed on {label}")
            self.assertEqual(p_pre.stdout, "", f"pre_tool emitted non-empty stdout on {label}: {p_pre.stdout!r}")
            self.assertEqual(p_pre.stderr, "", f"pre_tool emitted stderr on {label}: {p_pre.stderr!r}")

            # Stop: exit 0, strictly 1 JSON object equal to '{}' (no decision), empty stderr
            p_stop = run_hook(_STOP_SCRIPT, raw_bytes, cwd=self.temp_dir, env=self.test_env)
            self.assertEqual(p_stop.returncode, 0, f"stop failed on {label}")
            self.assertEqual(p_stop.stderr, "", f"stop emitted stderr on {label}: {p_stop.stderr!r}")
            objs = _parse_json_objects(p_stop.stdout)
            self.assertEqual(
                objs,
                [{}],
                f"stop must emit strictly one '{{}}' on {label}, got: {p_stop.stdout!r}",
            )
            self.assertNotIn("decision", p_stop.stdout)

    def test_parser_internal_exception_fails_open_zero_bytes_and_background_errors_exit_zero(self) -> None:
        # §4.6: Internal parser/lexer exception -> 0 bytes passthrough (NOT force_ask)
        payload = json.dumps(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": r"Remove-Item -Recurse C:\Windows"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        with mock.patch("agc.guard.extract.extract_commands", side_effect=RuntimeError("simulated parser bug")):
            self.assertIsNone(guard_engine.main(payload, self.test_env))

        # §4.1 & §4.3: Stop hook spawn failure -> still '{}' without decision and logs warning
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        tx_path = store.transcript_path_for(store_root, "cid-spawn-boom")
        os.makedirs(os.path.dirname(tx_path), exist_ok=True)
        with open(tx_path, "w", encoding="utf-8", newline="\n") as tf:
            tf.write(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "hi"}) + "\n")
            tf.write(
                json.dumps(
                    {
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "input_tokens": 500000,
                        "cache_read_tokens": 0,
                    }
                )
                + "\n"
            )
        stop_payload = json.dumps(
            {
                "hookEventName": "Stop",
                "conversationId": "cid-spawn-boom",
                "parentConversationId": "",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
                "continuationActive": False,
                "lastUserInput": "hi",
                "transcriptPath": tx_path,
            }
        )
        with mock.patch("agc.compact.spawn.spawn_worker", side_effect=OSError("simulated spawn failure")):
            out = stop_hook.main(stop_payload, self.make_env(AGC_IMMEDIATE_TOKENS="400000"))
        self.assertEqual(out, "{}")
        self.assertNotIn("decision", out)

        # §4.5: scan.main and worker.main suppress any unhandled exception, log it, and exit 0
        with mock.patch("agc.compact.scan.run_scan", side_effect=RuntimeError("simulated scan crash")):
            self.assertEqual(scan.main([], environ=self.test_env), 0)
        with mock.patch("agc.compact.worker.run_job", side_effect=RuntimeError("simulated worker crash")):
            self.assertEqual(worker.main(["--job", os.path.join(self.temp_dir, "missing.json")], environ=self.test_env), 0)

        log_path = os.path.join(self.state_dir, "logs", "agc.log")
        self.assertTrue(os.path.isfile(log_path))
        with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
            log_content = lf.read()
        self.assertIn("simulated scan crash", log_content)
        self.assertIn("simulated worker crash", log_content)


if __name__ == "__main__":
    unittest.main()
