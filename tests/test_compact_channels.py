"""Comprehensive tests for agc.compact.channels (ACP stub, stable window, v2.1 B3 transaction)."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sqlite3
import textwrap
import unittest

from agc.compact import channels, state as state_mod, store
from tests._helpers import IsolatedTestCase

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS conversation_summaries (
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


def _iso_from_epoch(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000+00:00")

_ACP_STUB_CODE = textwrap.dedent(
    """\
    import json
    import os
    import sys
    import threading
    import time

    args = sys.argv[1:]
    if "--version" in args:
        print(os.environ.get("STUB_VERSION", "1.5.30"))
        sys.exit(0)

    mode = os.environ.get("STUB_MODE", "ok")
    tx_path = os.environ.get("STUB_TX_PATH", "")
    base_step = int(os.environ.get("STUB_BASE_STEP", "1"))
    delay_sec = float(os.environ.get("STUB_DELAY_SEC", "0.0"))
    late_reply_delay = float(os.environ.get("STUB_LATE_REPLY_DELAY", "0.15"))
    log_path = os.environ.get("STUB_LOG_PATH", "")

    def log_event(obj):
        if log_path:
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(json.dumps(obj) + "\\n")

    def append_steps(steps):
        if not tx_path:
            return
        with open(tx_path, "a", encoding="utf-8") as tf:
            for st in steps:
                tf.write(json.dumps(st) + "\\n")
            tf.flush()

    def send(obj):
        sys.stdout.write(json.dumps(obj) + "\\n")
        sys.stdout.flush()

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        log_event(msg)
        method = msg.get("method")
        req_id = msg.get("id")

        if method == "initialize":
            if mode == "fail_init_eof":
                sys.exit(0)
            if mode == "fail_init_rpc":
                send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "init boom"}})
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1}})
        elif method == "session/load":
            if mode == "fail_load_rpc":
                send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "wrong store"}})
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {"loaded": True}})
        elif method == "session/prompt":
            if mode == "prompt_eof":
                sys.exit(0)
            if mode == "prompt_timeout":
                time.sleep(5.0)
                sys.exit(0)
            if mode == "flood_pipes":
                for i in range(600):
                    send({"jsonrpc": "2.0", "method": "session/progress", "params": {"n": i, "pad": "A" * 512}})
                for i in range(600):
                    sys.stderr.write(f"stderr flood line {i} " + ("B" * 512) + "\\n")
                sys.stderr.flush()
                append_steps([
                    {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"},
                ])
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
            elif mode == "permission_request":
                send({
                    "jsonrpc": "2.0",
                    "id": 77,
                    "method": "session/request_permission",
                    "params": {"tool": "run_command"},
                })
                # Read the client's rejection reply for id 77
                reply_raw = sys.stdin.readline()
                if reply_raw:
                    log_event({"permission_reply": json.loads(reply_raw)})
                append_steps([
                    {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"},
                ])
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
            elif mode == "echo_only":
                append_steps([
                    {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"},
                ])
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
            elif mode == "silent_no_change":
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
            elif mode == "delayed_checkpoint":
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
                sys.stdout.flush()
                # Exit immediately so AcpClient closes cleanly while background writer flushes later
                marker = os.environ.get("STUB_DONE_MARKER", "")
                if marker:
                    with open(marker, "w", encoding="utf-8") as mf:
                        mf.write("prompt_done")
                sys.exit(0)
            elif mode == "reply_before_checkpoint":
                append_steps([
                    {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": base_step + 2, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "hi"},
                    {"step_index": base_step + 3, "type": "CHECKPOINT", "status": "DONE"},
                ])
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
            elif mode == "checkpoint_then_immediate_reply":
                append_steps([
                    {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"},
                    {"step_index": base_step + 3, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "oops"},
                ])
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
            elif mode == "checkpoint_then_delayed_reply":
                append_steps([
                    {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"},
                ])
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
                marker = os.environ.get("STUB_DONE_MARKER", "")
                if marker:
                    with open(marker, "w", encoding="utf-8") as mf:
                        mf.write("checkpoint_done")
                sys.exit(0)
            else:
                append_steps([
                    {"step_index": base_step + 1, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": base_step + 2, "type": "CHECKPOINT", "status": "DONE"},
                ])
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
    """
)


class TestCompactChannels(IsolatedTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.stub_path = self.write_agy_stub(_ACP_STUB_CODE, name="acp_stub")
        self.plugin_dir = os.path.join(self.gemini_dir, "config", "plugins", "agy-guard-compact")
        os.makedirs(self.plugin_dir, exist_ok=True)
        with open(os.path.join(self.plugin_dir, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)
        cfg_path = os.path.join(self.gemini_dir, "config", "config.json")
        os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump({"plugins": {"agy-guard-compact": {"enabled": True}}}, f)
        self.tx_path = os.path.join(
            self.gemini_dir,
            "antigravity-cli",
            "brain",
            "cid-1",
            ".system_generated",
            "logs",
            "transcript.jsonl",
        )
        os.makedirs(os.path.dirname(self.tx_path), exist_ok=True)
        self.base_steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "initial task"},
            {"step_index": 1, "type": "CHECKPOINT", "status": "DONE"},  # historical old CHECKPOINT
            {"step_index": 2, "type": "USER_INPUT", "content": "next task"},
            {
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": 300000,
                "cache_read_tokens": 150000,
            },
        ]
        self._write_base_transcript()

    def _write_base_transcript(self, app_dir: str = "antigravity-cli", cid: str = "cid-1") -> int:
        tx_path = store.transcript_path_for(os.path.join(self.gemini_dir, app_dir), cid)
        os.makedirs(os.path.dirname(tx_path), exist_ok=True)
        with open(tx_path, "w", encoding="utf-8", newline="\n") as f:
            for st in self.base_steps:
                f.write(json.dumps(st) + "\n")
        return os.path.getsize(tx_path)

    def _upsert_sqlite_row(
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
            conn.execute(_CREATE_TABLE_SQL)
            conn.execute(
                """
                INSERT OR REPLACE INTO conversation_summaries (
                    conversation_id, title, preview, step_count, last_modified_time,
                    workspace_uris, status, source, project_id, agent_name,
                    parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                    not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                    app_data_dir, raw_summary, group_id
                ) VALUES (?, 'T', '', 4, ?, ?, 'CASCADE_RUN_STATUS_IDLE', 'CLI', '', '', '', 0, '', '', 0, 0, ?, 2, ?, X'', '')
                """,
                (
                    cid,
                    _iso_from_epoch(modified_ts),
                    json.dumps([ws_uri]),
                    _iso_from_epoch(modified_ts - 10.0),
                    app_dir,
                ),
            )
            conn.commit()
        return db_path

    def _enabled_channels(
        self,
        *,
        app_dir: str = "antigravity-cli",
        agy_version: str = "1.5.30",
        ls_version: str | None = None,
    ) -> dict:
        data = state_mod.default_channels()
        data["channels"][app_dir] = {
            "channel": "acp",
            "appDir": app_dir,
            "storeRoot": os.path.join(self.gemini_dir, app_dir),
            "agyVersion": agy_version,
            "lsVersion": ls_version,
            "host": socket.gethostname(),
            "verifiedAt": "2026-12-14T00:00:00Z",
            "verifiedConversation": "m1-cid",
            "baselineStepIndex": 1,
            "baselineFileSize": 128,
            "baselinePrefixSha256": "a" * 64,
            "verifiedStepIndex": 3,
            "verification": "baseline_delta_verified",
            "baselineConsumed": True,
            "expectedDeltaTypes": ["USER_INPUT", "CHECKPOINT"],
            "enabled": True,
        }
        return data

    def _run_tx(
        self,
        *,
        mode: str = "ok",
        app_dir: str = "antigravity-cli",
        channels_data: dict | None = None,
        state: dict | None = None,
        extra_env: dict[str, str] | None = None,
        save_state_fn=None,
        now: float = 10000.0,
    ):
        tx_path = store.transcript_path_for(os.path.join(self.gemini_dir, app_dir), "cid-1")
        if not os.path.isfile(tx_path):
            self._write_base_transcript(app_dir=app_dir, cid="cid-1")
        base_size = os.path.getsize(tx_path)
        base_sha = store.compute_file_prefix_sha256(tx_path, base_size)
        self.assertIsNotNone(base_sha)
        db_path = self._upsert_sqlite_row(app_dir, "cid-1", modified_ts=now - 60.0)
        env_overrides = {
            "STUB_MODE": mode,
            "STUB_TX_PATH": tx_path,
            "STUB_BASE_STEP": "3",
            "AGC_VERIFY_STABLE_SEC": "0.2",
            "AGC_VERIFY_TIMEOUT_SEC": "1.5",
            "AGC_COMPACT_TIMEOUT_SEC": "5.0",
            "AGC_COOLDOWN_SEC": "60",
            "PLUGIN_ROOT": self.plugin_dir,
        }
        if extra_env:
            env_overrides.update(extra_env)
        env = self.make_env(**env_overrides)
        st = state if state is not None else state_mod.default_state()
        state_mod.save_state(st, env)
        ch = channels_data if channels_data is not None else self._enabled_channels(app_dir=app_dir)
        state_mod.save_channels(ch, env)
        target = channels.CompactionTarget(
            cid="cid-1",
            app_dir=app_dir,
            channel="acp",
            store_root=os.path.join(self.gemini_dir, app_dir),
            transcript_path=tx_path,
            cwd=self.workspace_dir,
            baseline_step_index=3,
            baseline_file_size=base_size,
            baseline_prefix_sha256=str(base_sha),
            tokens=450000,
            plugin_root=self.plugin_dir,
        )
        return (
            channels._execute_compaction_transaction(
                state=st,
                target=target,
                environ=env,
                now=now,
                save_state_fn=save_state_fn,
                gate_ctx={
                    "environ": env,
                    "state": st,
                    "plugin_root": self.plugin_dir,
                    "db_path": db_path,
                    "mode": "direct",
                },
            ),
            st,
        )

    def test_factory_default_pending_manual_and_version_invalidation(self) -> None:
        # Empty channels.json -> pending_manual
        res, st = self._run_tx(channels_data=state_mod.default_channels())
        self.assertEqual(res.status, "pending_manual")
        self.assertEqual(st["compacted"]["antigravity-cli:cid-1"]["status"], "pending_manual")
        self.assertFalse(st["channelHealth"]["acp"]["disabled"])

        # agyVersion mismatch -> pending_manual
        res_ver, _ = self._run_tx(
            channels_data=self._enabled_channels(agy_version="1.4.0"),
            extra_env={"STUB_VERSION": "1.5.30"},
        )
        self.assertEqual(res_ver.status, "pending_manual")
        self.assertEqual(res_ver.reason, "agy_version_mismatch")

        # Desktop lsVersion mismatch -> pending_manual
        res_ls, _ = self._run_tx(
            app_dir="antigravity",
            channels_data=self._enabled_channels(app_dir="antigravity", ls_version="2.40.0"),
            extra_env={"AGC_LS_VERSION": "2.41.0"},
        )
        self.assertEqual(res_ls.status, "pending_manual")
        self.assertEqual(res_ls.reason, "ls_version_mismatch")

    def test_normal_ok_and_flood_pipes_and_permission_rejection(self) -> None:
        res, st = self._run_tx(mode="ok")
        self.assertEqual(res.status, "ok")
        self.assertIsNone(st["inFlight"])
        self.assertEqual(st["compacted"]["antigravity-cli:cid-1"]["status"], "ok")
        self.assertFalse(st["channelHealth"]["acp"]["disabled"])

        # Pipe flood (stdout notifications + stderr) must not deadlock
        self._write_base_transcript()
        res_flood, _ = self._run_tx(mode="flood_pipes")
        self.assertEqual(res_flood.status, "ok")

        # Server-initiated permission request must be rejected with JSON-RPC error
        self._write_base_transcript()
        log_path = os.path.join(self.temp_dir, "acp_events.jsonl")
        res_perm, _ = self._run_tx(mode="permission_request", extra_env={"STUB_LOG_PATH": log_path})
        self.assertEqual(res_perm.status, "ok")
        self.assertIn("session/request_permission", res_perm.rejected_server_requests)
        with open(log_path, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]
        replies = [e["permission_reply"] for e in events if "permission_reply" in e]
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["id"], 77)
        self.assertIn("error", replies[0])

    def test_echo_only_and_old_checkpoint_do_not_count(self) -> None:
        # Echo only -> timeout -> unresolved + disabled
        res_echo, st_echo = self._run_tx(
            mode="echo_only",
            extra_env={"AGC_VERIFY_TIMEOUT_SEC": "0.35", "AGC_VERIFY_STABLE_SEC": "0.15"},
        )
        self.assertEqual(res_echo.status, "unresolved")
        self.assertTrue(st_echo["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st_echo["compacted"]["antigravity-cli:cid-1"]["status"], "unresolved")

        # Historical CHECKPOINT at step 1 (<= baseline 3) must NOT count as new CHECKPOINT
        self._write_base_transcript()
        res_old, st_old = self._run_tx(
            mode="silent_no_change",
            extra_env={"AGC_VERIFY_TIMEOUT_SEC": "0.35", "AGC_VERIFY_STABLE_SEC": "0.15"},
        )
        self.assertEqual(res_old.status, "unresolved")
        self.assertTrue(st_old["channelHealth"]["acp"]["disabled"])

    def test_pre_prompt_failure_retryable_and_disables_after_three(self) -> None:
        st = state_mod.default_state()
        for attempt, ts in enumerate((1000.0, 2000.0, 3000.0), start=1):
            res, st = self._run_tx(
                mode="fail_load_rpc" if attempt != 2 else "fail_init_eof",
                state=st,
                now=ts,
            )
            self.assertEqual(res.status, "error")
            self.assertIsNone(st["inFlight"])
            self.assertEqual(st["channelHealth"]["acp"]["consecutiveErrors"], attempt)
            if attempt < 3:
                self.assertFalse(st["channelHealth"]["acp"]["disabled"])
            else:
                self.assertTrue(st["channelHealth"]["acp"]["disabled"])

        # Also: failure persisting prompt_sent before sending prompt -> pre_prompt failure (NOT sent, NOT unresolved)
        st2 = state_mod.default_state()
        log_path = os.path.join(self.temp_dir, "persist_fail.jsonl")
        save_calls = {"n": 0}

        def fail_second_save(state_obj, env_obj):
            save_calls["n"] += 1
            if save_calls["n"] == 2:
                raise OSError("disk full before prompt")
            state_mod.save_state(state_obj, env_obj)

        res2, st2 = self._run_tx(
            mode="ok",
            state=st2,
            extra_env={"STUB_LOG_PATH": log_path},
            save_state_fn=fail_second_save,
        )
        self.assertEqual(res2.status, "error")
        self.assertFalse(st2["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st2["compacted"]["antigravity-cli:cid-1"]["status"], "error")
        with open(log_path, "r", encoding="utf-8") as f:
            methods = [json.loads(line).get("method") for line in f if line.strip()]
        self.assertNotIn("session/prompt", methods)

    def test_prompt_sent_eof_and_timeout_become_unresolved(self) -> None:
        res_eof, st_eof = self._run_tx(mode="prompt_eof")
        self.assertEqual(res_eof.status, "unresolved")
        self.assertIsNone(st_eof["inFlight"])
        self.assertTrue(st_eof["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st_eof["compacted"]["antigravity-cli:cid-1"]["status"], "unresolved")

        self._write_base_transcript()
        res_to, st_to = self._run_tx(
            mode="prompt_timeout",
            extra_env={"AGC_COMPACT_TIMEOUT_SEC": "1.5"},
        )
        self.assertEqual(res_to.status, "unresolved")
        self.assertTrue(st_to["channelHealth"]["acp"]["disabled"])

    def test_delayed_checkpoint_within_and_beyond_timeout(self) -> None:
        import threading
        import time

        # Late CHECKPOINT arriving after session/prompt returns, within timeout -> ok
        marker1 = os.path.join(self.temp_dir, "m_delay_ok.txt")

        def _append_after_marker(marker_path: str, wait_s: float) -> None:
            deadline = time.monotonic() + 5.0
            while not os.path.isfile(marker_path) and time.monotonic() < deadline:
                time.sleep(0.02)
            time.sleep(wait_s)
            with open(self.tx_path, "a", encoding="utf-8") as tf:
                tf.write(json.dumps({"step_index": 4, "type": "USER_INPUT", "content": "/compact"}) + "\n")
                tf.write(json.dumps({"step_index": 5, "type": "CHECKPOINT", "status": "DONE"}) + "\n")

        t1 = threading.Thread(target=_append_after_marker, args=(marker1, 0.25))
        t1.start()
        try:
            res_ok, st_ok = self._run_tx(
                mode="delayed_checkpoint",
                extra_env={
                    "STUB_DONE_MARKER": marker1,
                    "AGC_VERIFY_STABLE_SEC": "0.2",
                    "AGC_VERIFY_TIMEOUT_SEC": "2.0",
                },
            )
        finally:
            t1.join(timeout=3.0)
        self.assertEqual(res_ok.status, "ok")
        self.assertFalse(st_ok["channelHealth"]["acp"]["disabled"])

        # Late CHECKPOINT arriving AFTER verify timeout -> unresolved + disabled
        self._write_base_transcript()
        marker2 = os.path.join(self.temp_dir, "m_delay_late.txt")
        t2 = threading.Thread(target=_append_after_marker, args=(marker2, 0.7))
        t2.start()
        try:
            res_late, st_late = self._run_tx(
                mode="delayed_checkpoint",
                extra_env={
                    "STUB_DONE_MARKER": marker2,
                    "AGC_VERIFY_STABLE_SEC": "0.15",
                    "AGC_VERIFY_TIMEOUT_SEC": "0.3",
                },
            )
        finally:
            t2.join(timeout=3.0)
        self.assertEqual(res_late.status, "unresolved")
        self.assertTrue(st_late["channelHealth"]["acp"]["disabled"])

    def test_planner_reply_before_or_after_checkpoint_fails(self) -> None:
        import threading
        import time

        # Case A: PLANNER_RESPONSE before CHECKPOINT -> fail
        res_before, st_before = self._run_tx(mode="reply_before_checkpoint")
        self.assertEqual(res_before.status, "unresolved")
        self.assertTrue(st_before["channelHealth"]["acp"]["disabled"])

        # Case B: CHECKPOINT then immediate PLANNER_RESPONSE -> fail
        self._write_base_transcript()
        res_after, st_after = self._run_tx(mode="checkpoint_then_immediate_reply")
        self.assertEqual(res_after.status, "unresolved")
        self.assertTrue(st_after["channelHealth"]["acp"]["disabled"])

        # Case C: CHECKPOINT flushes first, PLANNER_RESPONSE flushes in a later poll inside stable window!
        # Must NOT declare ok on first sight of CHECKPOINT.
        self._write_base_transcript()
        marker = os.path.join(self.temp_dir, "m_late_reply.txt")

        def _append_late_reply() -> None:
            deadline = time.monotonic() + 5.0
            while not os.path.isfile(marker) and time.monotonic() < deadline:
                time.sleep(0.02)
            time.sleep(0.2)
            with open(self.tx_path, "a", encoding="utf-8") as tf:
                tf.write(
                    json.dumps(
                        {"step_index": 6, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "late"}
                    )
                    + "\n"
                )

        t = threading.Thread(target=_append_late_reply)
        t.start()
        try:
            res_late_reply, st_late_reply = self._run_tx(
                mode="checkpoint_then_delayed_reply",
                extra_env={
                    "STUB_DONE_MARKER": marker,
                    "AGC_VERIFY_STABLE_SEC": "0.6",
                    "AGC_VERIFY_TIMEOUT_SEC": "2.5",
                },
            )
        finally:
            t.join(timeout=3.0)
        self.assertEqual(res_late_reply.status, "unresolved")
        self.assertIn("forbidden_step_type:PLANNER_RESPONSE", res_late_reply.reason)
        self.assertTrue(st_late_reply["channelHealth"]["acp"]["disabled"])

    def test_observer_deterministic_poll_waits_for_stable_window(self) -> None:
        # Poll 1 sees CHECKPOINT; Poll 2 (inside stable window) appends PLANNER_RESPONSE -> MUST fail!
        base_size = self._write_base_transcript()
        with open(self.tx_path, "a", encoding="utf-8") as tf:
            tf.write(json.dumps({"step_index": 4, "type": "USER_INPUT", "content": "/compact"}) + "\n")
            tf.write(json.dumps({"step_index": 5, "type": "CHECKPOINT", "status": "DONE"}) + "\n")

        clock = {"t": 0.0, "sleeps": 0}

        def fake_monotonic() -> float:
            return clock["t"]

        def fake_sleep(dt: float) -> None:
            clock["sleeps"] += 1
            clock["t"] += dt
            if clock["sleeps"] == 2:
                with open(self.tx_path, "a", encoding="utf-8") as tf:
                    tf.write(
                        json.dumps(
                            {"step_index": 6, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "bad"}
                        )
                        + "\n"
                    )

        ver = channels.observe_compaction_delta(
            self.tx_path,
            3,
            base_size,
            ["USER_INPUT", "CHECKPOINT"],
            verify_timeout_sec=10.0,
            verify_stable_sec=1.0,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_monotonic,
        )
        self.assertFalse(ver.ok)
        self.assertEqual(ver.reason, "forbidden_step_type:PLANNER_RESPONSE")
        self.assertGreaterEqual(clock["sleeps"], 2)

    def test_stale_inflight_recovery_both_phases(self) -> None:
        # Phase 1: stale pre_prompt -> retryable error, channel not disabled yet
        st_pre = state_mod.default_state()
        st_pre["inFlight"] = {
            "cid": "cid-stale-pre",
            "appDir": "antigravity-cli",
            "channel": "acp",
            "baselineLastStepIndex": 5,
            "baselineFileSize": 200,
            "phase": "pre_prompt",
            "startedAt": 100.0,
        }
        recovered = channels.recover_stale_in_flight(st_pre, self.test_env, now=200.0)
        self.assertTrue(recovered)
        self.assertIsNone(st_pre["inFlight"])
        self.assertEqual(st_pre["channelHealth"]["acp"]["consecutiveErrors"], 1)
        self.assertFalse(st_pre["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st_pre["compacted"]["antigravity-cli:cid-stale-pre"]["status"], "error")

        # Phase 2: stale prompt_sent -> unresolved + channel immediately disabled
        st_sent = state_mod.default_state()
        st_sent["inFlight"] = {
            "cid": "cid-stale-sent",
            "appDir": "antigravity-cli",
            "channel": "acp",
            "baselineLastStepIndex": 5,
            "baselineFileSize": 200,
            "phase": "prompt_sent",
            "startedAt": 100.0,
        }
        recovered2 = channels.recover_stale_in_flight(st_sent, self.test_env, now=200.0)
        self.assertTrue(recovered2)
        self.assertIsNone(st_sent["inFlight"])
        self.assertTrue(st_sent["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st_sent["compacted"]["antigravity-cli:cid-stale-sent"]["status"], "unresolved")

    def test_prompt_pre_write_timeout_stays_pre_prompt_while_started_write_becomes_unresolved(self) -> None:
        from unittest import mock

        # 1. Timeout BEFORE stdin.write starts -> pre_prompt error (NOT unresolved, channel NOT disabled)
        st_pre = state_mod.default_state()
        with mock.patch.object(
            channels.AcpClient,
            "_session_prompt_compact",
            side_effect=channels.AcpTimeoutError("acp_timeout:session/prompt", write_started=False),
        ):
            res_pre, st_pre = self._run_tx(mode="ok", state=st_pre)
        self.assertEqual(res_pre.status, "error")
        self.assertTrue(res_pre.reason.startswith("pre_prompt:"))
        self.assertFalse(st_pre["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st_pre["compacted"]["antigravity-cli:cid-1"]["status"], "error")

        # 2. Timeout AFTER stdin.write started -> unresolved + channel disabled
        st_started = state_mod.default_state()
        with mock.patch.object(
            channels.AcpClient,
            "_session_prompt_compact",
            side_effect=channels.AcpTimeoutError("acp_timeout:session/prompt", write_started=True),
        ):
            res_started, st_started = self._run_tx(mode="ok", state=st_started)
        self.assertEqual(res_started.status, "unresolved")
        self.assertTrue(st_started["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st_started["compacted"]["antigravity-cli:cid-1"]["status"], "unresolved")

    def test_final_send_gate_all_checks_and_pre_write_version_change_rollback(self) -> None:
        from unittest import mock

        now = 2_000_000.0
        plugin_dir = self.plugin_dir

        base_size = self._write_base_transcript()
        base_sha = store.compute_file_prefix_sha256(self.tx_path, base_size)
        self.assertIsNotNone(base_sha)
        db_path = self._upsert_sqlite_row("antigravity-cli", "cid-1", modified_ts=now - 60.0)
        state_mod.save_channels(self._enabled_channels(), self.test_env)

        base_job = {
            "cid": "cid-1",
            "appDir": "antigravity-cli",
            "storeRoot": os.path.join(self.gemini_dir, "antigravity-cli"),
            "storeChannel": "acp",
            "channel": "acp",
            "transcriptPath": self.tx_path,
            "lastStepIndex": 3,
            "fileSize": base_size,
            "prefixSha256": base_sha,
            "stopTs": now - 10.0,
            "tokens": 450000,
            "cwd": self.workspace_dir,
            "pluginRoot": plugin_dir,
        }
        base_ctx = {
            "environ": self.make_env(
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_JOB_TTL_SEC="600",
                AGC_COOLDOWN_SEC="1800",
                PLUGIN_ROOT=plugin_dir,
            ),
            "state": state_mod.default_state(),
            "plugin_root": plugin_dir,
            "db_path": db_path,
            "mode": "stop_job",
        }

        # Happy path passes all 3 stages
        g_ok = channels.final_send_gate(base_job, base_ctx, now_fn=lambda: now)
        self.assertTrue(g_ok.ok, g_ok)

        # 1. Invalid cid rejected before path join
        g_cid = channels.final_send_gate({**base_job, "cid": r"..\evil"}, base_ctx, now_fn=lambda: now)
        self.assertFalse(g_cid.ok)
        self.assertEqual(g_cid.reason, "invalid_cid")

        # 2. Disabled via env
        g_dis = channels.final_send_gate(
            base_job,
            {**base_ctx, "environ": self.make_env(AGC_DISABLE_COMPACT="1", PLUGIN_ROOT=plugin_dir)},
            now_fn=lambda: now,
        )
        self.assertFalse(g_dis.ok)
        self.assertTrue(g_dis.reason.startswith("disabled:"))

        # 3. Expired TTL & future stopTs rejected
        g_ttl = channels.final_send_gate({**base_job, "stopTs": now - 601.0}, base_ctx, now_fn=lambda: now)
        self.assertFalse(g_ttl.ok)
        self.assertEqual(g_ttl.reason, "job_ttl_expired")

        g_fut = channels.final_send_gate({**base_job, "stopTs": now + 5.0}, base_ctx, now_fn=lambda: now)
        self.assertFalse(g_fut.ok)
        self.assertEqual(g_fut.reason, "future_stop_ts")

        # 3b. Target binding mismatch in Stage 1 rejected immediately
        g_mis = channels.final_send_gate(
            base_job,
            {**base_ctx, "expected_target": {"cid": "cid-other", "appDir": "antigravity-cli", "channel": "acp"}},
            now_fn=lambda: now,
        )
        self.assertFalse(g_mis.ok)
        self.assertEqual(g_mis.reason, "target_binding_mismatch")

        # 3c. AcpClient raw write, request & prompt methods are private (R3B/R4A)
        self.assertFalse(hasattr(channels, "execute_compaction_transaction"))
        for forbidden_pub in ("request", "send_json", "write_json", "raw_request", "session_prompt_compact"):
            self.assertFalse(hasattr(channels.AcpClient, forbidden_pub))

        # 4. Version upgrade right during persist(prompt_sent) -> 0 bytes written to stdin, clean rollback to pending_manual
        st_ver = state_mod.default_state()
        env_ver = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=self.tx_path,
            STUB_BASE_STEP="3",
            AGC_COMPACT_TIMEOUT_SEC="5.0",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="0.5",
            PLUGIN_ROOT=plugin_dir,
        )
        state_mod.save_state(st_ver, env_ver)
        state_mod.save_channels(self._enabled_channels(agy_version="1.5.30"), env_ver)
        ver_state = {"v": "1.5.30"}
        stdin_writes: list[bytes] = []
        orig_start = channels.AcpClient.start

        class _SpyStdin:
            def __init__(self, inner):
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

        def upgrade_on_prompt_sent(state_obj, env_arg=None, **kwargs):
            state_mod.save_state(state_obj, env_arg, **kwargs)
            inf = state_obj.get("inFlight")
            if isinstance(inf, dict) and inf.get("phase") == "prompt_sent":
                ver_state["v"] = "2.0.0"

        bound_target = channels.CompactionTarget(
            cid="cid-1",
            app_dir="antigravity-cli",
            channel="acp",
            store_root=os.path.join(self.gemini_dir, "antigravity-cli"),
            transcript_path=self.tx_path,
            cwd=self.workspace_dir,
            baseline_step_index=3,
            baseline_file_size=base_size,
            baseline_prefix_sha256=str(base_sha),
            tokens=450000,
            plugin_root=plugin_dir,
        )
        with (
            mock.patch.object(channels.AcpClient, "start", autospec=True, side_effect=wrapped_start),
            mock.patch("agc.compact.discover.get_agy_version", side_effect=lambda *_a, **_kw: ver_state["v"]),
        ):
            res_upg = channels._execute_compaction_transaction(
                state=st_ver,
                target=bound_target,
                environ=env_ver,
                now_fn=lambda: now,
                save_state_fn=upgrade_on_prompt_sent,
                gate_ctx={
                    "environ": env_ver,
                    "state": st_ver,
                    "plugin_root": plugin_dir,
                    "db_path": db_path,
                    "mode": "direct",
                },
            )

        self.assertEqual([w for w in stdin_writes if b'"session/prompt"' in w], [])
        self.assertEqual(res_upg.status, "pending_manual")
        self.assertEqual(res_upg.reason, "agy_version_mismatch")
        self.assertIsNone(st_ver["inFlight"])
        self.assertFalse(st_ver["channelHealth"]["acp"]["disabled"])
        disk_st = state_mod.load_state(env_ver)
        self.assertIsNone(disk_st["inFlight"])
        self.assertEqual(disk_st["compacted"]["antigravity-cli:cid-1"]["status"], "pending_manual")
        self.assertEqual(disk_st["compacted"]["antigravity-cli:cid-1"]["detail"], "agy_version_mismatch")

    def test_r4a_r4c_writer_invariants_8field_binding_and_no_callback(self) -> None:
        import inspect

        # R4A public surface narrowed
        self.assertFalse(hasattr(channels, "execute_compaction_transaction"))
        self.assertFalse(hasattr(channels.AcpClient, "session_prompt_compact"))
        pub_client = sorted(m for m in dir(channels.AcpClient) if not m.startswith("_"))
        self.assertEqual(pub_client, ["close", "initialize", "session_load", "start"])

        # R4C on_before_write completely removed from all write/request methods
        for fn in (
            channels.AcpClient._send_json,
            channels.AcpClient._request,
            channels.AcpClient._session_prompt_compact,
        ):
            self.assertNotIn("on_before_write", inspect.signature(fn).parameters)

        # R4C 8-field strict target/job matching (including prefixSha256 & stopTs None symmetry)
        now = 2_100_000.0
        base_size = self._write_base_transcript()
        base_sha = store.compute_file_prefix_sha256(self.tx_path, base_size)
        self.assertIsNotNone(base_sha)
        target = channels.CompactionTarget(
            cid="cid-1",
            app_dir="antigravity-cli",
            channel="acp",
            store_root=os.path.join(self.gemini_dir, "antigravity-cli"),
            transcript_path=self.tx_path,
            cwd=self.workspace_dir,
            baseline_step_index=3,
            baseline_file_size=base_size,
            baseline_prefix_sha256=str(base_sha),
            tokens=450000,
            plugin_root=self.plugin_dir,
            stop_ts=now - 10.0,
        )
        ok_match, _ = channels._targets_strictly_match(target, target.to_gate_job())
        self.assertTrue(ok_match)

        bad_sha = ("0" if str(base_sha)[0] != "0" else "1") * 64
        j_bad_sha = target.to_gate_job()
        j_bad_sha["prefixSha256"] = bad_sha
        self.assertFalse(channels._targets_strictly_match(target, j_bad_sha)[0])

        j_no_stop = target.to_gate_job()
        j_no_stop.pop("stopTs", None)
        self.assertFalse(channels._targets_strictly_match(target, j_no_stop)[0])

        target_no_stop = channels.CompactionTarget(
            cid="cid-1",
            app_dir="antigravity-cli",
            channel="acp",
            store_root=os.path.join(self.gemini_dir, "antigravity-cli"),
            transcript_path=self.tx_path,
            cwd=self.workspace_dir,
            baseline_step_index=3,
            baseline_file_size=base_size,
            baseline_prefix_sha256=str(base_sha),
            tokens=450000,
            plugin_root=self.plugin_dir,
            stop_ts=None,
        )
        self.assertFalse(channels._targets_strictly_match(target_no_stop, target.to_gate_job())[0])

        # R4B resetAt check downgrades pre-reset channel record to pending_manual
        st_rst = state_mod.default_state()
        st_rst["resetAt"] = 1_800_000_000.0
        ch_old = self._enabled_channels()
        ch_old["channels"]["antigravity-cli"]["verifiedAt"] = "2026-01-01T00:00:00Z"
        eff_st, eff_rsn, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st_rst, ch_old, self.test_env
        )
        self.assertEqual(eff_st, "pending_manual")
        self.assertIn("reset", eff_rsn)

    def _build_1000_record_state(self, base_ts: float) -> dict:
        st = state_mod.default_state()
        dedup = st["dedup"]
        for i in range(1000):
            hist_cid = f"cid-hist-{i:04d}"
            key = state_mod.make_compacted_key("antigravity-cli", hist_cid)
            dedup[key] = {
                "cid": hist_cid,
                "appDir": "antigravity-cli",
                "channel": "acp",
                "status": "ok",
                "lastStepIndex": 10,
                "maxCompletedStepIndex": 10,
                "completedSteps": [10],
                "attemptedAt": base_ts - 86400.0 - float(i),
            }
        return st

    def _write_config_enabled(self, is_enabled: bool) -> None:
        cfg_path = os.path.join(self.gemini_dir, "config", "config.json")
        os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
        with open(cfg_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"plugins": {"agy-guard-compact": {"enabled": is_enabled}}}, f)

    def test_r6_r5a_stage3_five_step_zero_io_and_1000_records_race(self) -> None:
        import builtins
        import time
        from unittest import mock
        from agc.compact import enabled as enabled_mod

        stop_ts = 1_830_000_000.0
        now_ok = stop_ts + 599.9
        now_expired = stop_ts + 600.9

        base_size = self._write_base_transcript()
        base_sha = store.compute_file_prefix_sha256(self.tx_path, base_size)
        self.assertIsNotNone(base_sha)
        db_path = self._upsert_sqlite_row("antigravity-cli", "cid-1", modified_ts=stop_ts - 10.0)
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")

        def _make_job_and_ctx(env_obj: dict[str, str]) -> tuple[dict, dict]:
            job = {
                "cid": "cid-1",
                "appDir": "antigravity-cli",
                "storeRoot": cli_sr,
                "storeChannel": "acp",
                "channel": "acp",
                "transcriptPath": self.tx_path,
                "lastStepIndex": 3,
                "fileSize": base_size,
                "prefixSha256": str(base_sha),
                "stopTs": stop_ts,
                "tokens": 450000,
                "cwd": self.workspace_dir,
                "pluginRoot": self.plugin_dir,
            }
            ctx = {
                "environ": env_obj,
                "state": state_mod.default_state(),
                "plugin_root": self.plugin_dir,
                "db_path": db_path,
                "mode": "stop_job",
            }
            return job, ctx

        orig_start = channels.AcpClient.start

        def _spy_start(writes_out: list[bytes], on_prompt=None):
            class _SpyStdin:
                def __init__(self, inner) -> None:
                    self._inner = inner

                def write(self, data: bytes) -> int:
                    raw = bytes(data)
                    if b'"session/prompt"' in raw and callable(on_prompt):
                        on_prompt(raw)
                    writes_out.append(raw)
                    return self._inner.write(data)

                def flush(self) -> None:
                    self._inner.flush()

                def close(self) -> None:
                    self._inner.close()

                def __getattr__(self, name: str):
                    return getattr(self._inner, name)

            def _wrapped(self_client) -> None:
                orig_start(self_client)
                if self_client._proc is not None and self_client._proc.stdin is not None:
                    self_client._proc.stdin = _SpyStdin(self_client._proc.stdin)  # type: ignore[assignment]

            return _wrapped

        # 1. Structural zero-I/O and zero-full-schema-revalidation after is_plugin_enabled -> stdin.write
        self._write_config_enabled(True)
        state_mod.save_channels(self._enabled_channels(), self.test_env)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)
        env_zio = self.make_env(
            STUB_MODE="silent_no_change",
            STUB_VERSION="1.5.30",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
        )
        job_zio, ctx_zio = _make_job_and_ctx(env_zio)
        armed = {"on": False}
        enabled_true_count = {"n": 0}
        pre_write_load_count = {"n": 0}
        prompt_written = {"yes": False}
        violations: list[str] = []
        writes_zio: list[bytes] = []

        orig_is_enabled = enabled_mod.is_plugin_enabled
        orig_open = builtins.open
        orig_stat = os.stat
        orig_lstat = os.lstat
        orig_exists = os.path.exists
        orig_load_state = state_mod.load_state
        orig_load_channels = state_mod.load_channels
        orig_validate_schema = state_mod.validate_state_schema

        def _guard(op_name: str, fn):
            def _wrapped(*args, **kwargs):
                if armed["on"]:
                    armed["on"] = False
                    violations.append(op_name)
                    raise AssertionError(f"Forbidden operation {op_name} after is_plugin_enabled")
                return fn(*args, **kwargs)

            return _wrapped

        def _hook_load_state(*args, **kwargs):
            if armed["on"]:
                armed["on"] = False
                violations.append("state_mod.load_state")
                raise AssertionError("Forbidden state_mod.load_state after is_plugin_enabled")
            res = orig_load_state(*args, **kwargs)
            if not prompt_written["yes"]:
                pre_write_load_count["n"] += 1
            return res

        def _hook_is_enabled(*args, **kwargs):
            res = orig_is_enabled(*args, **kwargs)
            if isinstance(res, tuple) and res and res[0] is True:
                enabled_true_count["n"] += 1
                armed["on"] = True
            return res

        def _on_prompt_zio(_raw: bytes) -> None:
            armed["on"] = False
            prompt_written["yes"] = True

        with (
            mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=_spy_start(writes_zio, on_prompt=_on_prompt_zio),
            ),
            mock.patch.object(enabled_mod, "is_plugin_enabled", side_effect=_hook_is_enabled),
            mock.patch.object(builtins, "open", side_effect=_guard("builtins.open", orig_open)),
            mock.patch.object(os, "stat", side_effect=_guard("os.stat", orig_stat)),
            mock.patch.object(os, "lstat", side_effect=_guard("os.lstat", orig_lstat)),
            mock.patch.object(os.path, "exists", side_effect=_guard("os.path.exists", orig_exists)),
            mock.patch.object(state_mod, "load_state", side_effect=_hook_load_state),
            mock.patch.object(
                state_mod, "load_channels", side_effect=_guard("state_mod.load_channels", orig_load_channels)
            ),
            mock.patch.object(
                state_mod,
                "validate_state_schema",
                side_effect=_guard("state_mod.validate_state_schema", orig_validate_schema),
            ),
        ):
            client_zio = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_zio,
            )
            try:
                client_zio.start()
                dl = time.monotonic() + 5.0
                client_zio.initialize(dl)
                client_zio.session_load("cid-1", self.workspace_dir, dl)
                client_zio._session_prompt_compact(
                    "cid-1", dl, gate_job=job_zio, gate_ctx=ctx_zio, now_fn=lambda: now_ok
                )
            finally:
                armed["on"] = False
                client_zio.close(force_kill=True)

        self.assertEqual(violations, [])
        self.assertGreaterEqual(enabled_true_count["n"], 1)
        self.assertEqual(len([w for w in writes_zio if b'"session/prompt"' in w]), 1)
        last_load_seq = pre_write_load_count["n"]
        self.assertGreaterEqual(last_load_seq, 2)

        # 2. Race 1: flip config.json enabled=False during final 1000-record load_state -> 0 writes
        self._write_config_enabled(True)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)
        writes_r1: list[bytes] = []
        r1_calls = {"n": 0}

        def _r1_load(*args, **kwargs):
            r1_calls["n"] += 1
            res = orig_load_state(*args, **kwargs)
            if r1_calls["n"] == last_load_seq:
                self._write_config_enabled(False)
            return res

        with (
            mock.patch.object(
                channels.AcpClient, "start", autospec=True, side_effect=_spy_start(writes_r1)
            ),
            mock.patch.object(state_mod, "load_state", side_effect=_r1_load),
        ):
            client_r1 = channels.AcpClient(
                self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=env_zio
            )
            try:
                client_r1.start()
                dl = time.monotonic() + 5.0
                client_r1.initialize(dl)
                client_r1.session_load("cid-1", self.workspace_dir, dl)
                with self.assertRaises(channels.AcpPreWriteCancelledError) as ctx_r1:
                    client_r1._session_prompt_compact(
                        "cid-1", dl, gate_job=job_zio, gate_ctx=ctx_zio, now_fn=lambda: now_ok
                    )
            finally:
                client_r1.close(force_kill=True)
        self.assertTrue(ctx_r1.exception.gate_result.reason.startswith("disabled:"))
        self.assertEqual([w for w in writes_r1 if b'"session/prompt"' in w], [])
        self.assertIsNone(state_mod.load_state(self.test_env)["inFlight"])

        # 3. Race 2: advance now_fn 599.9s -> 600.9s (TTL=600) during final 1000-record load_state -> 0 writes
        self._write_config_enabled(True)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)
        writes_r2: list[bytes] = []
        r2_calls = {"n": 0}
        clock_r2 = {"now": now_ok}

        def _r2_load(*args, **kwargs):
            r2_calls["n"] += 1
            res = orig_load_state(*args, **kwargs)
            if r2_calls["n"] == last_load_seq:
                clock_r2["now"] = now_expired
            return res

        with (
            mock.patch.object(
                channels.AcpClient, "start", autospec=True, side_effect=_spy_start(writes_r2)
            ),
            mock.patch.object(state_mod, "load_state", side_effect=_r2_load),
        ):
            client_r2 = channels.AcpClient(
                self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=env_zio
            )
            try:
                client_r2.start()
                dl = time.monotonic() + 5.0
                client_r2.initialize(dl)
                client_r2.session_load("cid-1", self.workspace_dir, dl)
                with self.assertRaises(channels.AcpPreWriteCancelledError) as ctx_r2:
                    client_r2._session_prompt_compact(
                        "cid-1",
                        dl,
                        gate_job=job_zio,
                        gate_ctx=ctx_zio,
                        now_fn=lambda: clock_r2["now"],
                    )
            finally:
                client_r2.close(force_kill=True)
        self.assertEqual(ctx_r2.exception.gate_result.reason, "job_ttl_expired")
        self.assertEqual([w for w in writes_r2 if b'"session/prompt"' in w], [])
        self.assertIsNone(state_mod.load_state(self.test_env)["inFlight"])

    def test_r6_r5b_fsync_eio_aborts_prompt_sent_with_zero_writes(self) -> None:
        import errno
        import time
        from unittest import mock

        now = 1_830_020_000.0
        base_size = self._write_base_transcript()
        base_sha = store.compute_file_prefix_sha256(self.tx_path, base_size)
        self.assertIsNotNone(base_sha)
        db_path = self._upsert_sqlite_row("antigravity-cli", "cid-1", modified_ts=now - 60.0)
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")

        self._write_config_enabled(True)
        state_mod.save_channels(self._enabled_channels(), self.test_env)
        state_mod.save_state(state_mod.default_state(), self.test_env)

        env_fs = self.make_env(
            STUB_MODE="ok",
            STUB_VERSION="1.5.30",
            STUB_TX_PATH=self.tx_path,
            STUB_BASE_STEP="3",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        orig_start = channels.AcpClient.start

        def _spy_start(writes_out: list[bytes]):
            class _SpyStdin:
                def __init__(self, inner) -> None:
                    self._inner = inner

                def write(self, data: bytes) -> int:
                    writes_out.append(bytes(data))
                    return self._inner.write(data)

                def flush(self) -> None:
                    self._inner.flush()

                def close(self) -> None:
                    self._inner.close()

                def __getattr__(self, name: str):
                    return getattr(self._inner, name)

            def _wrapped(self_client) -> None:
                orig_start(self_client)
                if self_client._proc is not None and self_client._proc.stdin is not None:
                    self_client._proc.stdin = _SpyStdin(self_client._proc.stdin)  # type: ignore[assignment]

            return _wrapped

        # 1. Direct _session_prompt_compact with os.fsync EIO -> raises error, 0 stdin writes
        job_fs = {
            "cid": "cid-1",
            "appDir": "antigravity-cli",
            "storeRoot": cli_sr,
            "storeChannel": "acp",
            "channel": "acp",
            "transcriptPath": self.tx_path,
            "lastStepIndex": 3,
            "fileSize": base_size,
            "prefixSha256": str(base_sha),
            "stopTs": now - 10.0,
            "tokens": 450000,
            "cwd": self.workspace_dir,
            "pluginRoot": self.plugin_dir,
        }
        ctx_fs = {
            "environ": env_fs,
            "state": state_mod.default_state(),
            "plugin_root": self.plugin_dir,
            "db_path": db_path,
            "mode": "stop_job",
        }
        writes_direct: list[bytes] = []

        def _raise_eio(_fd: int) -> None:
            raise OSError(errno.EIO, "simulated fsync EIO")

        with mock.patch.object(
            channels.AcpClient, "start", autospec=True, side_effect=_spy_start(writes_direct)
        ):
            client_d = channels.AcpClient(
                self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=env_fs
            )
            try:
                client_d.start()
                dl = time.monotonic() + 5.0
                client_d.initialize(dl)
                client_d.session_load("cid-1", self.workspace_dir, dl)
                with mock.patch.object(os, "fsync", side_effect=_raise_eio):
                    with self.assertRaises(channels._AcpPromptSentPersistError) as ctx_err:
                        client_d._session_prompt_compact(
                            "cid-1", dl, gate_job=job_fs, gate_ctx=ctx_fs, now_fn=lambda: now
                        )
            finally:
                client_d.close(force_kill=True)
        self.assertIsInstance(ctx_err.exception.__cause__, OSError)
        self.assertEqual(ctx_err.exception.__cause__.errno, errno.EIO)  # type: ignore[union-attr]
        self.assertEqual([w for w in writes_direct if b'"session/prompt"' in w], [])
        self.assertEqual([n for n in os.listdir(self.state_dir) if n.endswith(".tmp")], [])

        # 2. Full _execute_compaction_transaction with fsync EIO on prompt_sent -> error (never ok), 0 writes
        state_mod.save_state(state_mod.default_state(), self.test_env)
        target_tx = channels.CompactionTarget(
            cid="cid-1",
            app_dir="antigravity-cli",
            channel="acp",
            store_root=cli_sr,
            transcript_path=self.tx_path,
            cwd=self.workspace_dir,
            baseline_step_index=3,
            baseline_file_size=base_size,
            baseline_prefix_sha256=str(base_sha),
            tokens=450000,
            plugin_root=self.plugin_dir,
            stop_ts=now - 10.0,
        )
        writes_tx: list[bytes] = []
        orig_save = state_mod.save_state
        orig_fsync = os.fsync
        arm_fsync = {"on": False}

        def _guarded_fsync(fd: int) -> None:
            if arm_fsync["on"]:
                raise OSError(errno.EIO, "simulated prompt_sent fsync EIO")
            orig_fsync(fd)

        def _save_hook(st_obj, *args, **kwargs):
            inf = st_obj.get("inFlight") if isinstance(st_obj, dict) else None
            if isinstance(inf, dict) and inf.get("phase") == "prompt_sent":
                arm_fsync["on"] = True
            try:
                return orig_save(st_obj, *args, **kwargs)
            finally:
                arm_fsync["on"] = False

        with (
            mock.patch.object(
                channels.AcpClient, "start", autospec=True, side_effect=_spy_start(writes_tx)
            ),
            mock.patch.object(os, "fsync", side_effect=_guarded_fsync),
        ):
            res_tx = channels._execute_compaction_transaction(
                state=state_mod.default_state(),
                target=target_tx,
                environ=env_fs,
                now_fn=lambda: now,
                save_state_fn=_save_hook,
                gate_ctx=ctx_fs,
            )
        self.assertEqual(res_tx.status, "error")
        self.assertEqual(res_tx.reason, "pre_prompt:prompt_sent_persist_failed")
        self.assertEqual([w for w in writes_tx if b'"session/prompt"' in w], [])
        self.assertEqual([n for n in os.listdir(self.state_dir) if n.endswith(".tmp")], [])


if __name__ == "__main__":
    unittest.main()
