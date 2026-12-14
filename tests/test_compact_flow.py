"""Tests for end-to-end compaction flows: scan dual branches, worker re-verify, enabled.py, and admin.py."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import textwrap
import unittest

from agc.compact import admin, enabled, scan, state as state_mod, store, worker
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

_FLOW_ACP_STUB = textwrap.dedent(
    """\
    import json
    import os
    import sys

    if "--version" in sys.argv[1:]:
        print("1.5.30")
        sys.exit(0)

    gemini_dir = os.environ["AGC_GEMINI_DIR"]
    app_dir = "antigravity-cli"
    for i, a in enumerate(sys.argv[1:]):
        if a == "--app-data-dir" and i + 2 < len(sys.argv):
            app_dir = sys.argv[i + 2]

    hook_mutate_cid = os.environ.get("STUB_MUTATE_OTHER_CID", "")
    call_log = os.environ.get("STUB_CALL_LOG", "")

    def send(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()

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
            cid = msg["params"]["sessionId"]
            if call_log:
                with open(call_log, "a", encoding="utf-8") as cf:
                    cf.write(cid + "\\n")
            tx = os.path.join(gemini_dir, app_dir, "brain", cid, ".system_generated", "logs", "transcript.jsonl")
            max_idx = 0
            with open(tx, "r", encoding="utf-8") as tf:
                for l in tf:
                    if l.strip():
                        max_idx = max(max_idx, int(json.loads(l).get("step_index", 0)))
            with open(tx, "a", encoding="utf-8") as tf:
                tf.write(json.dumps({"step_index": max_idx + 1, "type": "USER_INPUT", "content": "/compact"}) + "\\n")
                tf.write(json.dumps({"step_index": max_idx + 2, "type": "CHECKPOINT", "status": "DONE"}) + "\\n")
            # Simulate user continuing another conversation mid-batch!
            if hook_mutate_cid and cid != hook_mutate_cid:
                other_tx = os.path.join(gemini_dir, app_dir, "brain", hook_mutate_cid, ".system_generated", "logs", "transcript.jsonl")
                if os.path.isfile(other_tx):
                    with open(other_tx, "a", encoding="utf-8") as otf:
                        otf.write(json.dumps({"step_index": 99, "type": "USER_INPUT", "content": "actually keep going"}) + "\\n")
            send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
    """
)


def _iso_from_epoch(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000+00:00")


class TestEnabledResolution(IsolatedTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.plugins_dir = os.path.join(self.gemini_dir, "config", "plugins")
        self.plugin_dir = os.path.join(self.plugins_dir, "agy-guard-compact")
        os.makedirs(self.plugin_dir, exist_ok=True)
        with open(os.path.join(self.plugin_dir, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)

    def test_enabled_config_bom_bad_types_and_fallback(self) -> None:
        cfg_path = os.path.join(self.gemini_dir, "config", "config.json")

        # 1. No config.json -> falls back to plugin.json (no disabled key -> enabled)
        ok, reason = enabled.is_compact_enabled(self.plugin_dir, self.test_env)
        self.assertTrue(ok, reason)

        # 2. UTF-8 BOM config.json with enabled: false -> disabled
        with open(cfg_path, "w", encoding="utf-8-sig") as f:
            json.dump({"plugins": {"agy-guard-compact": {"enabled": False}}}, f)
        ok, reason = enabled.is_compact_enabled(self.plugin_dir, self.test_env)
        self.assertFalse(ok)
        self.assertEqual(reason, "disabled_in_config")

        # 3. Missing 'enabled' key inside plugins entry -> treated as enabled
        with open(cfg_path, "w", encoding="utf-8-sig") as f:
            json.dump({"plugins": {"agy-guard-compact": {}}}, f)
        ok, reason = enabled.is_compact_enabled(self.plugin_dir, self.test_env)
        self.assertTrue(ok)
        self.assertEqual(reason, "enabled_in_config_default")

        # 4. Non-boolean 'enabled' -> skip
        for bad_val in ("false", "true", 0, 1, None):
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump({"plugins": {"agy-guard-compact": {"enabled": bad_val}}}, f)
            ok, reason = enabled.is_compact_enabled(self.plugin_dir, self.test_env)
            self.assertFalse(ok)
            self.assertEqual(reason, "config_invalid_enabled_type")

        # 5. Corrupt config.json -> skip
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write("{broken")
        ok, reason = enabled.is_compact_enabled(self.plugin_dir, self.test_env)
        self.assertFalse(ok)
        self.assertEqual(reason, "config_invalid")

        # 6. No entry for plugin in config.json -> falls back to case-insensitive Plugin.json disabled
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump({"plugins": {"other-plugin": {"enabled": True}}}, f)
        os.unlink(os.path.join(self.plugin_dir, "plugin.json"))
        with open(os.path.join(self.plugin_dir, "Plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact", "disabled": True}, f)
        ok, reason = enabled.is_compact_enabled(self.plugin_dir, self.test_env)
        self.assertFalse(ok)
        self.assertEqual(reason, "disabled_in_plugin_manifest")

        # 7. AGC_DISABLE_COMPACT=1 overrides everything
        with open(os.path.join(self.plugin_dir, "Plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact", "disabled": False}, f)
        ok, reason = enabled.is_compact_enabled(
            self.plugin_dir, self.make_env(AGC_DISABLE_COMPACT="1")
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "disabled_by_env")

    def test_missing_dir_old_copy_and_junction_compatibility(self) -> None:
        # Missing directory -> skip
        ok, reason = enabled.is_compact_enabled(
            os.path.join(self.plugins_dir, "missing-dir"), self.test_env
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "plugin_dir_missing")

        # Dev/old copy outside <gemini_dir>\config\plugins -> skip
        dev_copy = os.path.join(self.temp_dir, "dev-copy")
        os.makedirs(dev_copy, exist_ok=True)
        with open(os.path.join(dev_copy, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)
        ok, reason = enabled.is_compact_enabled(dev_copy, self.test_env)
        self.assertFalse(ok)
        self.assertEqual(reason, "plugin_outside_config_plugins")

        # Logical canonical path MUST NOT call os.path.realpath (so directory junctions work).
        from unittest import mock

        with mock.patch("os.path.realpath", return_value=dev_copy):
            ok_logical, reason_logical = enabled.is_compact_enabled(self.plugin_dir, self.test_env)
            self.assertTrue(
                ok_logical,
                f"Expected logical path check without realpath to allow junction, got {reason_logical}",
            )

        # Also test real Windows directory junction when host allows mklink /J
        junc_path = os.path.join(self.plugins_dir, "agy-junction-plugin")
        proc = subprocess.run(
            f'cmd /c mklink /J "{junc_path}" "{dev_copy}"',
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode == 0 and os.path.isdir(junc_path):
            ok, reason = enabled.is_compact_enabled(junc_path, self.test_env)
            self.assertTrue(ok, f"Expected junction inside config/plugins to be enabled, got {reason}")


class TestCompactFlow(IsolatedTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_agy_stub(_FLOW_ACP_STUB, name="flow_agy")
        self.plugin_dir = os.path.join(self.gemini_dir, "config", "plugins", "agy-guard-compact")
        os.makedirs(self.plugin_dir, exist_ok=True)
        with open(os.path.join(self.plugin_dir, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)

        self.store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        self.db_path = os.path.join(self.store_root, "conversation_summaries.db")
        os.makedirs(self.store_root, exist_ok=True)
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(_CREATE_TABLE_SQL)
            conn.commit()

        # Enable antigravity-cli channel with matching stub version 1.5.30
        ch = state_mod.default_channels()
        ch["channels"]["antigravity-cli"] = {
            "channel": "acp",
            "appDir": "antigravity-cli",
            "storeRoot": self.store_root,
            "agyVersion": "1.5.30",
            "lsVersion": None,
            "host": socket.gethostname(),
            "verifiedAt": "2026-12-14T00:00:00Z",
            "verifiedConversation": "m1",
            "baselineStepIndex": 1,
            "baselineFileSize": 128,
            "baselinePrefixSha256": "a" * 64,
            "verifiedStepIndex": 3,
            "verification": "baseline_delta_verified",
            "baselineConsumed": True,
            "expectedDeltaTypes": ["USER_INPUT", "CHECKPOINT"],
            "enabled": True,
        }
        state_mod.save_channels(ch, self.test_env)

    def _add_conv(
        self,
        cid: str,
        *,
        tokens: int,
        modified_ts: float,
        cwd: str | None = None,
        last_step: int = 3,
    ) -> tuple[str, int]:
        ws = cwd if cwd is not None else self.workspace_dir
        ws_uri = json.dumps([Path(ws).as_uri()]) if ws else "[]"
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO conversation_summaries (
                    conversation_id, title, preview, step_count, last_modified_time,
                    workspace_uris, status, source, project_id, agent_name,
                    parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                    not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                    app_data_dir, raw_summary, group_id
                ) VALUES (?, 'T', '', ?, ?, ?, ?, 'CLI', '', '', '', 0, '', '', 0, 0, ?, 0, 'antigravity-cli', X'', '')
                """,
                (
                    cid,
                    last_step + 1,
                    _iso_from_epoch(modified_ts),
                    ws_uri,
                    store.IDLE_STATUS,
                    _iso_from_epoch(modified_ts - 10),
                ),
            )
            conn.commit()
        tx_path = store.transcript_path_for(self.store_root, cid)
        os.makedirs(os.path.dirname(tx_path), exist_ok=True)
        steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "do task"},
            {
                "step_index": last_step,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": tokens,
                "cache_read_tokens": 0,
            },
        ]
        with open(tx_path, "w", encoding="utf-8", newline="\n") as f:
            for st in steps:
                f.write(json.dumps(st) + "\n")
        return tx_path, os.path.getsize(tx_path)

    def _write_stop_job(self, cid: str, *, last_step: int, file_size: int, stop_ts: float, tokens: int) -> str:
        jobs_dir = state_mod.jobs_dir_path(self.test_env)
        os.makedirs(jobs_dir, exist_ok=True)
        tx_path = store.transcript_path_for(self.store_root, cid)
        prefix_sha = store.compute_file_prefix_sha256(tx_path, file_size) or ("0" * 64)
        job_path = os.path.join(jobs_dir, f"{cid}-{int(stop_ts * 1000)}.json")
        state_mod.atomic_write_json(
            job_path,
            {
                "cid": cid,
                "storeRoot": self.store_root,
                "appDir": "antigravity-cli",
                "transcriptPath": tx_path,
                "lastStepIndex": last_step,
                "fileSize": file_size,
                "prefixSha256": prefix_sha,
                "stopTs": stop_ts,
                "tokens": tokens,
                "pluginRoot": self.plugin_dir,
            },
            environ=self.test_env,
        )
        return job_path

    def test_scan_dual_threshold_and_fallback_three_cases(self) -> None:
        now = 2_000_000.0
        env = self.make_env(
            AGC_IDLE_TOKENS="150000",
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_MAX_SEC="0",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_VERIFY_STABLE_SEC="0.1",
            AGC_VERIFY_TIMEOUT_SEC="1.5",
            AGC_COOLDOWN_SEC="1800",
        )
        # 1. Idle branch (a): 200k tokens, idle 1200s -> selected
        self._add_conv("cid-idle-ok", tokens=200000, modified_ts=now - 1200)
        # 2. Fallback case 1 (NO job): 450k tokens, idle 60s (< 900s) -> NOT selected!
        self._add_conv("cid-fb-nojob", tokens=450000, modified_ts=now - 60)
        # 3. Fallback case 2 (EXPIRED job): 450k tokens, idle 60s, job age 900s > 600s -> NOT selected & cleaned!
        _, sz_exp = self._add_conv("cid-fb-expired", tokens=450000, modified_ts=now - 60)
        expired_job = self._write_stop_job(
            "cid-fb-expired", last_step=3, file_size=sz_exp, stop_ts=now - 900, tokens=450000
        )
        # 4. Fallback case 3 (VALID job): 450k tokens, idle 60s (>=30s), job age 60s <= 600s -> SELECTED!
        _, sz_val = self._add_conv("cid-fb-valid", tokens=450000, modified_ts=now - 60)
        valid_job = self._write_stop_job(
            "cid-fb-valid", last_step=3, file_size=sz_val, stop_ts=now - 60, tokens=450000
        )

        rc = scan.run_scan(environ=env, plugin_root=self.plugin_dir, now_fn=lambda: now)
        self.assertEqual(rc, 0)

        st = state_mod.load_state(env)
        self.assertEqual(st["compacted"]["antigravity-cli:cid-idle-ok"]["status"], "ok")
        self.assertEqual(st["compacted"]["antigravity-cli:cid-fb-valid"]["status"], "ok")
        self.assertNotIn("antigravity-cli:cid-fb-nojob", st["compacted"])
        self.assertNotIn("antigravity-cli:cid-fb-expired", st["compacted"])

        # Expired job cleaned up; valid job atomically renamed to .consumed
        self.assertFalse(os.path.exists(expired_job))
        self.assertFalse(os.path.exists(valid_job))
        self.assertTrue(os.path.isfile(valid_job + ".consumed"))

    def test_scan_mid_batch_user_continuation_aborts_second_candidate(self) -> None:
        now = 2_000_000.0
        call_log = os.path.join(self.temp_dir, "batch_calls.txt")
        self._add_conv("cid-a", tokens=200000, modified_ts=now - 1200)
        self._add_conv("cid-b", tokens=200000, modified_ts=now - 1200)

        env = self.make_env(
            AGC_IDLE_TOKENS="150000",
            AGC_IDLE_MIN_SEC="900",
            AGC_VERIFY_STABLE_SEC="0.1",
            AGC_VERIFY_TIMEOUT_SEC="1.5",
            STUB_MUTATE_OTHER_CID="cid-b",
            STUB_CALL_LOG=call_log,
        )
        rc = scan.run_scan(environ=env, plugin_root=self.plugin_dir, now_fn=lambda: now)
        self.assertEqual(rc, 0)

        with open(call_log, "r", encoding="utf-8") as f:
            called = [l.strip() for l in f if l.strip()]
        self.assertEqual(called, ["cid-a"])

    def test_worker_job_consumption_reverify_continuation_and_skip_cwd(self) -> None:
        now = 2_000_000.0
        env = self.make_env(
            AGC_STOP_DELAY_SEC="0",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.1",
            AGC_VERIFY_TIMEOUT_SEC="1.5",
        )

        # Case 1: User continued during delay -> worker aborts without sending
        tx1, sz1 = self._add_conv("cid-w-cont", tokens=450000, modified_ts=now - 10)
        job1 = self._write_stop_job("cid-w-cont", last_step=3, file_size=sz1, stop_ts=now - 5, tokens=450000)
        with open(tx1, "a", encoding="utf-8") as f:
            f.write(json.dumps({"step_index": 4, "type": "USER_INPUT", "content": "wait"}) + "\n")
            f.write(
                json.dumps(
                    {"step_index": 5, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 460000}
                )
                + "\n"
            )
        worker.run_job(job1, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
        self.assertTrue(os.path.isfile(job1 + ".consumed"))
        st = state_mod.load_state(env)
        self.assertNotIn("antigravity-cli:cid-w-cont", st["compacted"])

        # Case 2: Missing workspace cwd -> skip_cwd (does NOT fall back to HOME)
        missing_ws = os.path.join(self.temp_dir, "deleted-workspace")
        _, sz2 = self._add_conv("cid-w-badcwd", tokens=450000, modified_ts=now - 10, cwd=missing_ws)
        job2 = self._write_stop_job("cid-w-badcwd", last_step=3, file_size=sz2, stop_ts=now - 5, tokens=450000)
        worker.run_job(job2, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
        st = state_mod.load_state(env)
        self.assertEqual(st["compacted"]["antigravity-cli:cid-w-badcwd"]["status"], "skip_cwd")

        # Case 3: SQLite modified < 2s ago -> worker skips
        _, sz_recent = self._add_conv("cid-w-recent", tokens=450000, modified_ts=now - 0.5)
        job_recent = self._write_stop_job("cid-w-recent", last_step=3, file_size=sz_recent, stop_ts=now - 0.5, tokens=450000)
        worker.run_job(job_recent, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
        st = state_mod.load_state(env)
        self.assertNotIn("antigravity-cli:cid-w-recent", st["compacted"])

        # Case 4: Valid job -> compacted cleanly, then dedup blocks resend even after cooldown
        call_log = os.path.join(self.temp_dir, "dedup_calls.txt")
        env_log = self.make_env(
            AGC_STOP_DELAY_SEC="0",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.1",
            AGC_VERIFY_TIMEOUT_SEC="1.5",
            AGC_COOLDOWN_SEC="60",
            STUB_CALL_LOG=call_log,
        )
        _, sz3 = self._add_conv("cid-w-ok", tokens=450000, modified_ts=now - 10)
        job3 = self._write_stop_job("cid-w-ok", last_step=3, file_size=sz3, stop_ts=now - 5, tokens=450000)
        worker.run_job(job3, environ=env_log, now_fn=lambda: now, sleep_fn=lambda _: None)
        st = state_mod.load_state(env_log)
        self.assertEqual(st["compacted"]["antigravity-cli:cid-w-ok"]["status"], "ok")

        # Rewrite base transcript at same step_index=3 and attempt again far past cooldown -> MUST dedup!
        _, sz3_again = self._add_conv("cid-w-ok", tokens=450000, modified_ts=now + 5000)
        job3_again = self._write_stop_job("cid-w-ok", last_step=3, file_size=sz3_again, stop_ts=now + 5000, tokens=450000)
        worker.run_job(job3_again, environ=env_log, now_fn=lambda: now + 5010, sleep_fn=lambda _: None)
        with open(call_log, "r", encoding="utf-8") as f:
            calls = [l.strip() for l in f if l.strip()]
        self.assertEqual(calls, ["cid-w-ok"])

        # Case 5: Cooldown blocks retry after error until cooldown elapses; AGC_IDLE_MAX_SEC filters old sessions
        st_cd = state_mod.load_state(env_log)
        st_cd["compacted"]["antigravity-cli:cid-cd"] = {
            "cid": "cid-cd",
            "appDir": "antigravity-cli",
            "lastStepIndex": 3,
            "attemptedAt": now - 10,
            "tokensBefore": 200000,
            "channel": "acp",
            "status": "error",
            "detail": "pre_prompt:temp",
        }
        state_mod.save_state(st_cd, env_log)
        self._add_conv("cid-cd", tokens=200000, modified_ts=now - 1200)
        self._add_conv("cid-too-old", tokens=200000, modified_ts=now - 7200)
        env_scan_cd = self.make_env(
            AGC_IDLE_TOKENS="150000",
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_MAX_SEC="3600",
            AGC_COOLDOWN_SEC="600",
            AGC_VERIFY_STABLE_SEC="0.1",
            AGC_VERIFY_TIMEOUT_SEC="1.5",
            STUB_CALL_LOG=call_log,
        )
        scan.run_scan(environ=env_scan_cd, plugin_root=self.plugin_dir, now_fn=lambda: now)
        st_after_cd = state_mod.load_state(env_scan_cd)
        self.assertEqual(st_after_cd["compacted"]["antigravity-cli:cid-cd"]["status"], "error")
        self.assertNotIn("antigravity-cli:cid-too-old", st_after_cd["compacted"])

        # Corrupt state.json during scan MUST disable channels in channels.json and NOT rebuild state.json
        with open(state_mod.state_file_path(env_scan_cd), "w", encoding="utf-8") as f:
            f.write("{corrupt")
        self.assertEqual(scan.run_scan(environ=env_scan_cd, plugin_root=self.plugin_dir, now_fn=lambda: now), 0)
        ch_after = state_mod.load_channels(env_scan_cd)
        self.assertFalse(ch_after["channels"]["antigravity-cli"]["enabled"])
        with open(state_mod.state_file_path(env_scan_cd), "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "{corrupt")

    def test_skip_cwd_does_not_overwrite_unresolved_or_ok_records(self) -> None:
        now = 2_000_000.0
        missing_ws = os.path.join(self.temp_dir, "missing-ws-for-skip-cwd")

        _, sz_u = self._add_conv("cid-keep-unresolved", tokens=450000, modified_ts=now - 1200, cwd=missing_ws, last_step=3)
        _, sz_ok = self._add_conv("cid-keep-ok", tokens=450000, modified_ts=now - 1200, cwd=missing_ws, last_step=3)

        st = state_mod.default_state()
        st["compacted"]["antigravity-cli:cid-keep-unresolved"] = {
            "cid": "cid-keep-unresolved",
            "appDir": "antigravity-cli",
            "lastStepIndex": 2,
            "attemptedAt": now - 5000,
            "tokensBefore": 410000,
            "channel": "acp",
            "status": "unresolved",
            "detail": "prompt_eof",
        }
        st["compacted"]["antigravity-cli:cid-keep-ok"] = {
            "cid": "cid-keep-ok",
            "appDir": "antigravity-cli",
            "lastStepIndex": 3,
            "attemptedAt": now - 5000,
            "tokensBefore": 450000,
            "channel": "acp",
            "status": "ok",
            "detail": "checkpoint_verified",
        }
        state_mod.save_state(st, self.test_env)

        env = self.make_env(
            AGC_STOP_DELAY_SEC="0",
            AGC_IDLE_TOKENS="150000",
            AGC_IDLE_MIN_SEC="900",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_COOLDOWN_SEC="60",
        )

        # 1. scan.run_scan MUST preserve both unresolved and same-step ok records (not overwrite with skip_cwd)
        self.assertEqual(scan.run_scan(environ=env, plugin_root=self.plugin_dir, now_fn=lambda: now), 0)
        loaded_scan = state_mod.load_state(env)
        self.assertEqual(loaded_scan["compacted"]["antigravity-cli:cid-keep-unresolved"]["status"], "unresolved")
        self.assertEqual(loaded_scan["compacted"]["antigravity-cli:cid-keep-ok"]["status"], "ok")

        # 2. worker.run_job MUST also preserve unresolved and same-step ok records
        job_u = self._write_stop_job("cid-keep-unresolved", last_step=3, file_size=sz_u, stop_ts=now - 5, tokens=450000)
        job_ok = self._write_stop_job("cid-keep-ok", last_step=3, file_size=sz_ok, stop_ts=now - 5, tokens=450000)
        worker.run_job(job_u, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
        worker.run_job(job_ok, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
        loaded_worker = state_mod.load_state(env)
        self.assertEqual(loaded_worker["compacted"]["antigravity-cli:cid-keep-unresolved"]["status"], "unresolved")
        self.assertEqual(loaded_worker["compacted"]["antigravity-cli:cid-keep-ok"]["status"], "ok")

        # 3. worker.run_job MUST also skip without writing skip_cwd when channelHealth.acp.disabled is True
        _, sz_dis = self._add_conv("cid-chan-disabled", tokens=450000, modified_ts=now - 10, cwd=missing_ws, last_step=3)
        st_dis = state_mod.load_state(env)
        st_dis["channelHealth"]["acp"]["disabled"] = True
        st_dis["channelHealth"]["acp"]["reason"] = "incident"
        state_mod.save_state(st_dis, env)
        job_dis = self._write_stop_job("cid-chan-disabled", last_step=3, file_size=sz_dis, stop_ts=now - 5, tokens=450000)
        worker.run_job(job_dis, environ=env, now_fn=lambda: now, sleep_fn=lambda _: None)
        loaded_dis = state_mod.load_state(env)
        self.assertNotIn("antigravity-cli:cid-chan-disabled", loaded_dis["compacted"])

    def test_admin_m1_flow_and_readonly_status(self) -> None:
        # Prepare a fresh M1 conversation
        tx, _ = self._add_conv("cid-m1", tokens=10000, modified_ts=1_999_000.0, last_step=2)

        def _call_admin(argv: list[str], env: dict[str, str]) -> tuple[int, dict]:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = admin.main(argv, environ=env)
            return rc, json.loads(buf.getvalue())

        # Step 1: record-baseline
        rc, out = _call_admin(["record-baseline", "--app-dir", "antigravity-cli", "--cid", "cid-m1"], self.test_env)
        self.assertEqual(rc, 0)
        self.assertEqual(out["baseline"]["baselineLastStepIndex"], 2)

        # Step 2: before CHECKPOINT exists, enable-channel MUST reject
        rc, out = _call_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-m1"],
            self.test_env,
        )
        self.assertNotEqual(rc, 0)

        # Step 2b: dirty M1 delta with PLANNER_RESPONSE MUST be rejected by enable-channel
        tx_dirty, _ = self._add_conv("cid-m1-dirty", tokens=10000, modified_ts=1_999_000.0, last_step=2)
        rc, _ = _call_admin(["record-baseline", "--app-dir", "antigravity-cli", "--cid", "cid-m1-dirty"], self.test_env)
        self.assertEqual(rc, 0)
        with open(tx_dirty, "a", encoding="utf-8") as f:
            f.write(json.dumps({"step_index": 3, "type": "USER_INPUT", "content": "/compact"}) + "\n")
            f.write(json.dumps({"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE"}) + "\n")
            f.write(json.dumps({"step_index": 5, "type": "CHECKPOINT", "status": "DONE"}) + "\n")
        rc_dirty, _ = _call_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-m1-dirty"],
            self.test_env,
        )
        self.assertNotEqual(rc_dirty, 0)

        # Step 3: append clean /compact + CHECKPOINT -> enable-channel succeeds
        with open(tx, "a", encoding="utf-8") as f:
            f.write(json.dumps({"step_index": 3, "type": "USER_INPUT", "content": "/compact"}) + "\n")
            f.write(json.dumps({"step_index": 4, "type": "CHECKPOINT", "status": "DONE"}) + "\n")
        rc, out = _call_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-m1"],
            self.test_env,
        )
        self.assertEqual(rc, 0)
        self.assertTrue(out["entry"]["enabled"])
        self.assertEqual(out["entry"]["baselineStepIndex"], 2)

        # Step 3b: reusing the already-consumed baseline MUST fail
        rc_reuse, out_reuse = _call_admin(
            ["enable-channel", "--app-dir", "antigravity-cli", "--verified-conversation", "cid-m1"],
            self.test_env,
        )
        self.assertNotEqual(rc_reuse, 0)
        self.assertFalse(out_reuse["ok"])

        # Step 3c: desktop antigravity without detectable PE lsVersion MUST be rejected
        non_test_env = self.make_env(AGC_TEST_MODE="0", AGC_LS_VERSION="9.9.9")
        rc_desk, out_desk = _call_admin(
            ["record-baseline", "--app-dir", "antigravity", "--cid", "cid-desk"],
            non_test_env,
        )
        self.assertNotEqual(rc_desk, 0)
        self.assertFalse(out_desk["ok"])

        # Step 4: status is strictly read-only even on a nonexistent state_dir!
        fresh_state_dir = os.path.join(self.temp_dir, "uncreated_state_dir")
        env_ro = self.make_env(AGC_STATE_DIR=fresh_state_dir)
        rc, out = _call_admin(["status", "--plugin-root", self.plugin_dir], env_ro)
        self.assertEqual(rc, 0)
        self.assertTrue(out["ok"])
        self.assertFalse(os.path.exists(fresh_state_dir))

        # Step 5: resolve --reset-corrupt backs up corrupt state, clears dedup, and keeps channels disabled (R3H)
        st_path = state_mod.state_file_path(self.test_env)
        with open(st_path, "w", encoding="utf-8") as sf:
            sf.write("{corrupt-for-reset")
        rc_rc, out_rc = _call_admin(["resolve", "--reset-corrupt"], self.test_env)
        self.assertEqual(rc_rc, 0)
        self.assertTrue(out_rc["ok"])
        self.assertTrue(out_rc["resetCorrupt"])
        self.assertTrue(out_rc["dedupCleared"])
        self.assertTrue(out_rc["channelsDisabled"])
        self.assertTrue(out_rc["requiresM1Baseline"])
        self.assertTrue(out_rc["backupPath"] and os.path.isfile(out_rc["backupPath"]))
        with open(out_rc["backupPath"], "r", encoding="utf-8") as bf:
            self.assertEqual(bf.read(), "{corrupt-for-reset")
        st_after_reset = state_mod.load_state(self.test_env)
        self.assertEqual(st_after_reset["compacted"], {})
        self.assertEqual(st_after_reset["dedup"], {})
        ch_after_reset = state_mod.load_channels(self.test_env)
        self.assertFalse(ch_after_reset["channels"]["antigravity-cli"]["enabled"])
        self.assertEqual(ch_after_reset["channels"]["antigravity-cli"].get("disabledReason"), "state_corrupt_reset")


if __name__ == "__main__":
    unittest.main()
