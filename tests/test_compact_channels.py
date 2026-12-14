"""Comprehensive tests for agc.compact.channels (ACP stub, stable window, v2.1 B3 transaction)."""

from __future__ import annotations

import json
import os
import socket
import textwrap
import unittest

from agc.compact import channels, state as state_mod
from tests._helpers import IsolatedTestCase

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

    def _write_base_transcript(self) -> int:
        with open(self.tx_path, "w", encoding="utf-8", newline="\n") as f:
            for st in self.base_steps:
                f.write(json.dumps(st) + "\n")
        return os.path.getsize(self.tx_path)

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
        base_size = os.path.getsize(self.tx_path)
        env_overrides = {
            "STUB_MODE": mode,
            "STUB_TX_PATH": self.tx_path,
            "STUB_BASE_STEP": "3",
            "AGC_VERIFY_STABLE_SEC": "0.2",
            "AGC_VERIFY_TIMEOUT_SEC": "1.5",
            "AGC_COMPACT_TIMEOUT_SEC": "5.0",
            "AGC_COOLDOWN_SEC": "60",
        }
        if extra_env:
            env_overrides.update(extra_env)
        env = self.make_env(**env_overrides)
        st = state if state is not None else state_mod.default_state()
        ch = channels_data if channels_data is not None else self._enabled_channels(app_dir=app_dir)
        return (
            channels.execute_compaction_transaction(
                state=st,
                channels_data=ch,
                app_dir=app_dir,
                store_channel="acp",
                cid="cid-1",
                cwd=self.workspace_dir,
                transcript_path=self.tx_path,
                baseline_step_index=3,
                baseline_file_size=base_size,
                tokens=450000,
                environ=env,
                now=now,
                save_state_fn=save_state_fn,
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
            "session_prompt_compact",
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
            "session_prompt_compact",
            side_effect=channels.AcpTimeoutError("acp_timeout:session/prompt", write_started=True),
        ):
            res_started, st_started = self._run_tx(mode="ok", state=st_started)
        self.assertEqual(res_started.status, "unresolved")
        self.assertTrue(st_started["channelHealth"]["acp"]["disabled"])
        self.assertEqual(st_started["compacted"]["antigravity-cli:cid-1"]["status"], "unresolved")

    def test_final_send_gate_all_checks_and_pre_write_version_change_rollback(self) -> None:
        from unittest import mock
        from agc.compact import store

        now = 2_000_000.0
        plugin_dir = os.path.join(self.gemini_dir, "config", "plugins", "agy-guard-compact")
        os.makedirs(plugin_dir, exist_ok=True)
        with open(os.path.join(plugin_dir, "plugin.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "agy-guard-compact"}, f)

        base_size = self._write_base_transcript()
        base_sha = store.compute_file_prefix_sha256(self.tx_path, base_size)
        self.assertIsNotNone(base_sha)

        base_job = {
            "cid": "cid-1",
            "appDir": "antigravity-cli",
            "storeRoot": os.path.join(self.gemini_dir, "antigravity-cli"),
            "storeChannel": "acp",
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
            "environ": self.make_env(AGC_IMMEDIATE_TOKENS="400000", AGC_JOB_TTL_SEC="600", AGC_COOLDOWN_SEC="1800"),
            "state": state_mod.default_state(),
            "channels_data": self._enabled_channels(),
            "reload_channels": False,
            "plugin_root": plugin_dir,
            "mode": "stop_job",
            "check_enabled": True,
            "check_sqlite": False,
            "require_ttl": True,
        }

        # Happy path passes all checks
        g_ok = channels.final_send_gate(base_job, base_ctx, now_fn=lambda: now)
        self.assertTrue(g_ok.ok, g_ok)

        # 1. Invalid cid rejected before path join
        g_cid = channels.final_send_gate({**base_job, "cid": r"..\evil"}, base_ctx, now_fn=lambda: now)
        self.assertFalse(g_cid.ok)
        self.assertEqual(g_cid.reason, "invalid_cid")

        # 2. Disabled via env
        g_dis = channels.final_send_gate(
            base_job,
            {**base_ctx, "environ": self.make_env(AGC_DISABLE_COMPACT="1")},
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

        # 4. Version upgrade right during persist(prompt_sent) -> 0 bytes written to stdin, clean rollback to pending_manual
        st_ver = state_mod.default_state()
        env_ver = self.make_env(
            STUB_MODE="ok",
            STUB_TX_PATH=self.tx_path,
            STUB_BASE_STEP="3",
            AGC_COMPACT_TIMEOUT_SEC="5.0",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="0.5",
        )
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

        with (
            mock.patch.object(channels.AcpClient, "start", autospec=True, side_effect=wrapped_start),
            mock.patch("agc.compact.discover.get_agy_version", side_effect=lambda *_a, **_kw: ver_state["v"]),
        ):
            res_upg = channels.execute_compaction_transaction(
                state=st_ver,
                channels_data=self._enabled_channels(agy_version="1.5.30"),
                app_dir="antigravity-cli",
                store_channel="acp",
                cid="cid-1",
                cwd=self.workspace_dir,
                transcript_path=self.tx_path,
                baseline_step_index=3,
                baseline_file_size=base_size,
                baseline_prefix_sha256=base_sha,
                tokens=450000,
                environ=env_ver,
                now_fn=lambda: now,
                save_state_fn=upgrade_on_prompt_sent,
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


if __name__ == "__main__":
    unittest.main()
