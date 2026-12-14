"""Stage-4 Round-5 Rework Regression Tests (Codex review items R4A-R4G + P1 leftover).

Every test class inherits tests._helpers.IsolatedTestCase and strictly obeys safety
boundaries: explicit AGC_TEST_MODE=1, zero host ~/.gemini access, zero real agy.exe or
language_server.exe execution, zero real Windows Task Scheduler access, and SQLite ?mode=ro.
"""

from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timezone
import inspect
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
import unittest
from unittest import mock

from agc.compact import admin, channels, lock as lock_mod, scan, state as state_mod, store, worker
from agc.guard import engine, lexer, rules_secret, rules_vcs_sql, tripwire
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

_R5_ACP_STUB = textwrap.dedent(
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


def _is_valid_timestamp_value(val: object) -> bool:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val) > 0.0
    if isinstance(val, str) and val.strip():
        return store.parse_timestamp(val.strip()) is not None
    return False


class TestReworkR5CompactAndProcessRegressions(IsolatedTestCase):
    """Regressions for Round-5 Codex compact/process review items R4A, R4B, R4C, and P1."""

    def setUp(self) -> None:
        super().setUp()
        self.stub_path = self.write_agy_stub(_R5_ACP_STUB, name="r5_acp_stub")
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
                    f"R5 Test {cid}",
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
        cid = m1_cid or f"cid-r5-m1-{app_dir}-{int(time.time() * 1000) % 100000}"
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
    def _make_stdin_spy(
        stdin_writes: list[bytes],
        *,
        on_prompt_write=None,
    ):
        orig_start = channels.AcpClient.start

        class _SpyStdin:
            def __init__(self, inner) -> None:
                self._inner = inner

            def write(self, data: bytes) -> int:
                raw = bytes(data)
                if b'"session/prompt"' in raw and callable(on_prompt_write):
                    on_prompt_write(raw)
                stdin_writes.append(raw)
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

    @staticmethod
    def _get_tx_fn():
        return getattr(channels, "_execute_compaction_transaction", None) or getattr(
            channels, "execute_compaction_transaction", None
        )

    @staticmethod
    def _get_prompt_writer(client: channels.AcpClient):
        return getattr(client, "_session_prompt_compact", None) or getattr(
            client, "session_prompt_compact", None
        )

    def _prepare_candidate(
        self,
        cid: str,
        *,
        now: float,
        modified_offset: float = 60.0,
        tokens: int = 450000,
    ) -> tuple[str, str, int, str]:
        tx_path = self._write_transcript(
            "antigravity-cli",
            cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "u0"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": tokens},
            ],
        )
        db_path = self._upsert_sqlite_row(
            "antigravity-cli", cid, modified_ts=now - modified_offset, step_count=2
        )
        size = os.path.getsize(tx_path)
        sha = store.compute_file_prefix_sha256(tx_path, size)
        self.assertIsNotNone(sha)
        return tx_path, db_path, size, str(sha)

    def test_r5_r4a_writer_persists_prompt_sent_recovers_stale_and_reduces_public_surface(self) -> None:
        now = 1_820_000_000.0
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        failures: list[str] = []

        # --- 1. Public API surface reduction ---
        if hasattr(channels, "execute_compaction_transaction"):
            failures.append(
                "R4A.surface: agc.compact.channels still exposes public execute_compaction_transaction"
            )
        if hasattr(channels.AcpClient, "session_prompt_compact"):
            failures.append(
                "R4A.surface: AcpClient still exposes public session_prompt_compact"
            )
        for forbidden_raw in ("send_json", "write_json", "request", "raw_request"):
            if hasattr(channels.AcpClient, forbidden_raw):
                failures.append(
                    f"R4A.surface: AcpClient exposes raw public method {forbidden_raw!r}"
                )
        if not callable(getattr(worker, "run_job", None)):
            failures.append("R4A.surface: worker.run_job public entrypoint missing")
        if not callable(getattr(scan, "run_scan", None)):
            failures.append("R4A.surface: scan.run_scan public entrypoint missing")
        if not callable(getattr(admin, "main", None)):
            failures.append("R4A.surface: admin.main public entrypoint missing")

        tx_fn = self._get_tx_fn()
        if not callable(tx_fn):
            self.fail("Neither _execute_compaction_transaction nor execute_compaction_transaction exists")

        # Enable antigravity-cli channel via real M1 flow
        self._write_plugin_enabled(True)
        ch_valid = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r4a-m1"
        )

        # --- 2(a). Consecutive direct writer calls for same (appDir, cid, baselineStep) ---
        # Stub leaves transcript unmodified (STUB_TX_PATH="") so at-most-once MUST come from
        # persisting inFlight.phase="prompt_sent" before write and reloading disk state on Call 2.
        state_mod.save_state(state_mod.default_state(), self.test_env)
        cid_a = "cid-r4a-double-write"
        tx_a, db_a, size_a, sha_a = self._prepare_candidate(cid_a, now=now)
        plog_a = os.path.join(self.temp_dir, "r4a_double_prompts.jsonl")
        env_a = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_a,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        gate_job_a = {
            "cid": cid_a,
            "appDir": "antigravity-cli",
            "storeRoot": cli_sr,
            "storeChannel": "acp",
            "channel": "acp",
            "transcriptPath": tx_a,
            "lastStepIndex": 1,
            "fileSize": size_a,
            "prefixSha256": sha_a,
            "stopTs": now - 10.0,
            "tokens": 450000,
            "cwd": self.workspace_dir,
            "pluginRoot": self.plugin_dir,
        }
        base_ctx_a = {
            "environ": env_a,
            "state": state_mod.default_state(),
            "plugin_root": self.plugin_dir,
            "db_path": db_a,
            "mode": "stop_job",
        }
        writes_a: list[bytes] = []
        disk_before_stdin_write: list[dict] = []

        def _snap_state_on_write(_raw: bytes) -> None:
            try:
                disk_before_stdin_write.append(state_mod.load_state(env_a))
            except Exception as exc:
                disk_before_stdin_write.append({"_load_error": repr(exc)})

        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(writes_a, on_prompt_write=_snap_state_on_write),
        ):
            client_a = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_a,
            )
            writer_a = self._get_prompt_writer(client_a)
            if not callable(writer_a):
                self.fail("AcpClient exposes neither _session_prompt_compact nor session_prompt_compact")
            try:
                client_a.start()
                dl = time.monotonic() + 5.0
                client_a.initialize(dl)
                client_a.session_load(cid_a, self.workspace_dir, dl)

                # First call (should persist prompt_sent before write, then write once)
                try:
                    writer_a(
                        cid_a,
                        dl,
                        gate_job=dict(gate_job_a),
                        gate_ctx=copy.deepcopy(base_ctx_a),
                        now_fn=lambda: now,
                    )
                except Exception as exc:
                    failures.append(f"R4A.a: first valid writer call unexpectedly failed: {exc!r}")

                # Second call with same (appDir, cid, baselineStep) and stale cached state
                second_refused = False
                try:
                    writer_a(
                        cid_a,
                        dl,
                        gate_job=dict(gate_job_a),
                        gate_ctx=copy.deepcopy(base_ctx_a),
                        now_fn=lambda: now + 1.0,
                    )
                except Exception:
                    second_refused = True
            finally:
                client_a.close(force_kill=True)

        prompt_writes_a = [w for w in writes_a if b'"session/prompt"' in w]
        if len(prompt_writes_a) != 1:
            failures.append(
                f"R4A.a: consecutive writer calls must write at most once (expected 1, observed {len(prompt_writes_a)})"
            )
        if len(_read_json_lines(plog_a)) != 1:
            failures.append(
                f"R4A.a: stub received {len(_read_json_lines(plog_a))} prompt(s), expected exactly 1"
            )
        if not second_refused:
            failures.append("R4A.a: second writer call for same (appDir, cid, baselineStep) was not refused")
        if not disk_before_stdin_write:
            failures.append("R4A.a: precondition failed (no stdin write snapshot captured)")
        else:
            inf_pre = disk_before_stdin_write[0].get("inFlight")
            if (
                not isinstance(inf_pre, dict)
                or inf_pre.get("phase") != "prompt_sent"
                or inf_pre.get("cid") != cid_a
                or inf_pre.get("appDir") != "antigravity-cli"
                or inf_pre.get("baselineLastStepIndex") != 1
            ):
                failures.append(
                    f"R4A.a: writer did not persist inFlight(phase='prompt_sent') to disk before stdin.write: {inf_pre!r}"
                )

        # --- 2(b). Stale disk inFlight(phase="prompt_sent") recovery on both tx_fn and writer ---
        for entry_label in ("transaction", "writer"):
            cid_b = f"cid-r4a-stale-{entry_label}"
            tx_b, db_b, size_b, sha_b = self._prepare_candidate(cid_b, now=now)
            key_b = state_mod.make_compacted_key("antigravity-cli", cid_b)

            # Reset channels enabled and write stale inFlight(phase="prompt_sent") to disk state.json
            state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
            crashed_state = state_mod.default_state()
            crashed_state["inFlight"] = {
                "cid": cid_b,
                "appDir": "antigravity-cli",
                "channel": "acp",
                "baselineLastStepIndex": 1,
                "baselineFileSize": size_b,
                "baselinePrefixSha256": sha_b,
                "tokensBefore": 450000,
                "phase": "prompt_sent",
                "startedAt": now - 30.0,
            }
            state_mod.save_state(crashed_state, self.test_env)

            plog_b = os.path.join(self.temp_dir, f"r4a_stale_{entry_label}.jsonl")
            env_b = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx_b,
                STUB_PROMPT_LOG=plog_b,
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_JOB_TTL_SEC="600",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            target_b = channels.CompactionTarget(
                cid=cid_b,
                app_dir="antigravity-cli",
                channel="acp",
                store_root=cli_sr,
                transcript_path=tx_b,
                cwd=self.workspace_dir,
                baseline_step_index=1,
                baseline_file_size=size_b,
                baseline_prefix_sha256=sha_b,
                tokens=450000,
                plugin_root=self.plugin_dir,
                stop_ts=now - 10.0,
            )
            gate_ctx_b = {
                "environ": env_b,
                "state": state_mod.default_state(),  # stale clean cached state!
                "plugin_root": self.plugin_dir,
                "db_path": db_b,
                "mode": "stop_job",
            }
            writes_b: list[bytes] = []
            with mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_b),
            ):
                if entry_label == "transaction":
                    try:
                        tx_fn(
                            state=state_mod.default_state(),
                            target=target_b,
                            environ=env_b,
                            now_fn=lambda: now,
                            gate_ctx=gate_ctx_b,
                        )
                    except Exception:
                        pass
                else:
                    cli_b = channels.AcpClient(
                        self.stub_path,
                        self.gemini_dir,
                        "antigravity-cli",
                        self.workspace_dir,
                        environ=env_b,
                    )
                    w_b = self._get_prompt_writer(cli_b)
                    try:
                        cli_b.start()
                        dl_b = time.monotonic() + 5.0
                        cli_b.initialize(dl_b)
                        cli_b.session_load(cid_b, self.workspace_dir, dl_b)
                        try:
                            w_b(
                                cid_b,
                                dl_b,
                                gate_job=target_b.to_gate_job(),
                                gate_ctx=gate_ctx_b,
                                now_fn=lambda: now,
                            )
                        except Exception:
                            pass
                    finally:
                        cli_b.close(force_kill=True)

            if [w for w in writes_b if b'"session/prompt"' in w] or _read_json_lines(plog_b):
                failures.append(
                    f"R4A.b ({entry_label}): wrote session/prompt despite stale disk inFlight(prompt_sent)"
                )
            st_disk_b = state_mod.load_state(env_b)
            if st_disk_b.get("inFlight") is not None:
                failures.append(
                    f"R4A.b ({entry_label}): stale inFlight(prompt_sent) was not cleared on recovery: {st_disk_b.get('inFlight')!r}"
                )
            rec_b = st_disk_b.get("compacted", {}).get(key_b, {})
            if rec_b.get("status") != "unresolved":
                failures.append(
                    f"R4A.b ({entry_label}): stale inFlight(prompt_sent) not marked unresolved on disk: {rec_b!r}"
                )
            acp_dis = st_disk_b.get("channelHealth", {}).get("acp", {}).get("disabled") is True
            ch_disk_b = state_mod.load_channels(env_b)
            ch_dis = ch_disk_b.get("channels", {}).get("antigravity-cli", {}).get("enabled") is False
            if not (acp_dis or ch_dis):
                failures.append(
                    f"R4A.b ({entry_label}): stale inFlight(prompt_sent) did not disable channel on disk"
                )
            if not acp_dis:
                failures.append(
                    f"R4A.b ({entry_label}): disk state.json channelHealth.acp.disabled must be True after stale prompt_sent recovery"
                )

        # --- 2(c). Disk state/channel disabled or existing record overrides stale cached gate_ctx.state ---
        for subcase in ("disk_acp_health_disabled", "disk_existing_ok_record", "disk_channels_disabled"):
            cid_c = f"cid-r4a-cache-{subcase}"
            tx_c, db_c, size_c, sha_c = self._prepare_candidate(cid_c, now=now)
            key_c = state_mod.make_compacted_key("antigravity-cli", cid_c)

            state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
            disk_st = state_mod.default_state()
            if subcase == "disk_acp_health_disabled":
                disk_st["channelHealth"]["acp"]["disabled"] = True
                disk_st["channelHealth"]["acp"]["reason"] = "channel_disabled"
            elif subcase == "disk_existing_ok_record":
                state_mod.set_compacted_record(
                    disk_st,
                    key_c,
                    {
                        "cid": cid_c,
                        "appDir": "antigravity-cli",
                        "channel": "acp",
                        "status": "ok",
                        "lastStepIndex": 1,
                        "attemptedAt": now - 5000.0,
                        "tokensBefore": 450000,
                        "detail": "checkpoint_verified",
                    },
                )
            elif subcase == "disk_channels_disabled":
                ch_dis_obj = copy.deepcopy(ch_valid)
                ch_dis_obj["channels"]["antigravity-cli"]["enabled"] = False
                state_mod.save_channels(ch_dis_obj, self.test_env)
            state_mod.save_state(disk_st, self.test_env)

            plog_c = os.path.join(self.temp_dir, f"r4a_cache_{subcase}.jsonl")
            env_c = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH="",
                STUB_PROMPT_LOG=plog_c,
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_JOB_TTL_SEC="600",
            )
            job_c = {
                "cid": cid_c,
                "appDir": "antigravity-cli",
                "storeRoot": cli_sr,
                "storeChannel": "acp",
                "channel": "acp",
                "transcriptPath": tx_c,
                "lastStepIndex": 1,
                "fileSize": size_c,
                "prefixSha256": sha_c,
                "stopTs": now - 10.0,
                "tokens": 450000,
                "cwd": self.workspace_dir,
                "pluginRoot": self.plugin_dir,
            }
            # Caller supplies previously-valid cached state & channels!
            stale_ctx_c = {
                "environ": env_c,
                "state": state_mod.default_state(),
                "channels_data": copy.deepcopy(ch_valid),
                "plugin_root": self.plugin_dir,
                "db_path": db_c,
                "mode": "stop_job",
            }
            writes_c: list[bytes] = []
            with mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_c),
            ):
                cli_c = channels.AcpClient(
                    self.stub_path,
                    self.gemini_dir,
                    "antigravity-cli",
                    self.workspace_dir,
                    environ=env_c,
                )
                w_c = self._get_prompt_writer(cli_c)
                refused_c = False
                try:
                    cli_c.start()
                    dl_c = time.monotonic() + 5.0
                    cli_c.initialize(dl_c)
                    cli_c.session_load(cid_c, self.workspace_dir, dl_c)
                    try:
                        w_c(
                            cid_c,
                            dl_c,
                            gate_job=job_c,
                            gate_ctx=stale_ctx_c,
                            now_fn=lambda: now,
                        )
                    except Exception:
                        refused_c = True
                finally:
                    cli_c.close(force_kill=True)

            if not refused_c:
                failures.append(f"R4A.c ({subcase}): writer accepted stale cached gate_ctx.state instead of refusing")
            if [w for w in writes_c if b'"session/prompt"' in w] or _read_json_lines(plog_c):
                failures.append(f"R4A.c ({subcase}): writer wrote session/prompt despite disk state/channel block")

        self.assertEqual(failures, [], "R5 R4A failures:\n" + "\n".join(failures))

    def test_r5_r4b_reset_corrupt_disables_channels_first_and_enforces_reset_at(self) -> None:
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        failures: list[str] = []

        self._write_plugin_enabled(True)
        pre_reset_channels = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r4b-m1-old"
        )
        # Ensure wall clock strictly advances past pre-reset M1 verifiedAt (ISO 1s granularity)
        time.sleep(1.1)

        st_path = state_mod.state_file_path(self.test_env)
        ch_path = state_mod.channels_file_path(self.test_env)
        corrupt_raw = '{"version":2,"compacted":{},"dedup":{":bad":{"status":"ok","lastStepIndex":1,"attemptedAt":1000}},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}'
        with open(st_path, "w", encoding="utf-8", newline="\n") as sf:
            sf.write(corrupt_raw)

        # --- Part 1: channels.json write failure (WinError 5 / PermissionError) ---
        # Must exit non-zero and NEVER back up, clear, or modify state.json!
        orig_replace = os.replace
        orig_atomic_write = state_mod.atomic_write_json
        ch_norm = os.path.normcase(os.path.abspath(ch_path))

        def fail_channels_write(target_path: str, payload: dict, **kw) -> None:
            if os.path.normcase(os.path.abspath(target_path)) == ch_norm:
                exc = PermissionError(13, "Access is denied", target_path)
                exc.winerror = 5  # type: ignore[attr-defined]
                raise exc
            orig_atomic_write(target_path, payload, **kw)

        def fail_channels_replace(src: str, dst: str) -> None:
            if os.path.normcase(os.path.abspath(dst)) == ch_norm:
                exc = PermissionError(13, "Access is denied", dst)
                exc.winerror = 5  # type: ignore[attr-defined]
                raise exc
            orig_replace(src, dst)

        rc_fail: int | None = None
        out_fail: dict = {}
        unhandled_exc: Exception | None = None
        with (
            mock.patch.object(state_mod, "atomic_write_json", side_effect=fail_channels_write),
            mock.patch.object(os, "replace", side_effect=fail_channels_replace),
            mock.patch.object(state_mod, "REPLACE_RETRY_DELAY_SEC", 0.0),
        ):
            try:
                rc_fail, out_fail, _ = self._run_admin(["resolve", "--reset-corrupt"], self.test_env)
            except OSError as exc:
                unhandled_exc = exc

        if unhandled_exc is not None:
            failures.append(
                f"R4B.1: --reset-corrupt raised unhandled OSError instead of returning non-zero: {unhandled_exc!r}"
            )
        elif rc_fail == 0 or out_fail.get("ok") is True:
            failures.append(
                f"R4B.1: --reset-corrupt returned success despite channels.json write failure: rc={rc_fail}, out={out_fail!r}"
            )

        backups_after_fail = [
            name
            for name in os.listdir(self.state_dir)
            if name.startswith("state.json.corrupt.")
        ]
        if backups_after_fail:
            failures.append(
                f"R4B.1: --reset-corrupt backed up state.json despite channels.json failure: {backups_after_fail!r}"
            )
        if not os.path.isfile(st_path):
            failures.append("R4B.1: state.json was removed despite channels.json write failure")
        else:
            with open(st_path, "r", encoding="utf-8") as sf:
                disk_raw = sf.read()
            if disk_raw != corrupt_raw:
                failures.append(
                    f"R4B.1: state.json was modified/cleared despite channels.json write failure (got {disk_raw[:120]!r})"
                )

        # Restore original corrupt state.json & clean up any accidental backups from Part 1 before Part 2
        for bname in backups_after_fail:
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(self.state_dir, bname))
        with open(st_path, "w", encoding="utf-8", newline="\n") as sf:
            sf.write(corrupt_raw)
        state_mod.save_channels(copy.deepcopy(pre_reset_channels), self.test_env)

        # --- Part 2: Successful --reset-corrupt ordering, re-read verification, and resetAt ---
        op_order: list[str] = []
        orig_save_channels = state_mod.save_channels
        orig_load_channels = state_mod.load_channels
        orig_save_state = state_mod.save_state
        st_norm = os.path.normcase(os.path.abspath(st_path))

        def spy_save_channels(data, env_arg=None, **kw):
            op_order.append("save_channels")
            return orig_save_channels(data, env_arg, **kw)

        def spy_load_channels(env_arg=None):
            op_order.append("load_channels")
            return orig_load_channels(env_arg)

        def spy_replace_order(src: str, dst: str) -> None:
            if os.path.normcase(os.path.abspath(src)) == st_norm and ".corrupt." in dst:
                op_order.append("backup_state")
            orig_replace(src, dst)

        def spy_save_state(st_obj, env_arg=None, **kw):
            op_order.append("save_state")
            return orig_save_state(st_obj, env_arg, **kw)

        with (
            mock.patch.object(state_mod, "save_channels", side_effect=spy_save_channels),
            mock.patch.object(state_mod, "load_channels", side_effect=spy_load_channels),
            mock.patch.object(os, "replace", side_effect=spy_replace_order),
            mock.patch.object(state_mod, "save_state", side_effect=spy_save_state),
        ):
            rc_ok, out_ok, _ = self._run_admin(["resolve", "--reset-corrupt"], self.test_env)

        if rc_ok != 0 or out_ok.get("ok") is not True:
            failures.append(f"R4B.2: --reset-corrupt failed on healthy fs: rc={rc_ok}, out={out_ok!r}")
        else:
            if "save_channels" not in op_order or "backup_state" not in op_order or "save_state" not in op_order:
                failures.append(f"R4B.2: missing expected persistence operations in order log: {op_order!r}")
            else:
                idx_save_ch = op_order.index("save_channels")
                idx_backup = op_order.index("backup_state")
                idx_save_st = op_order.index("save_state")
                if not (idx_save_ch < idx_backup and idx_save_ch < idx_save_st):
                    failures.append(
                        f"R4B.2: channels.json must be disabled BEFORE backing up/clearing state.json; order={op_order!r}"
                    )
                reread_between = any(
                    idx_save_ch < i < min(idx_backup, idx_save_st)
                    for i, op in enumerate(op_order)
                    if op == "load_channels"
                )
                if not reread_between:
                    failures.append(
                        f"R4B.2: channels.json was not re-read verified between save_channels and state backup/clear; order={op_order!r}"
                    )

        st_post_reset = state_mod.load_state(self.test_env)
        ch_post_reset = state_mod.load_channels(self.test_env)
        if ch_post_reset.get("channels", {}).get("antigravity-cli", {}).get("enabled") is not False:
            failures.append(f"R4B.2: channels.json channel not disabled after --reset-corrupt: {ch_post_reset!r}")

        ch_reset_at = ch_post_reset.get("resetAt") or ch_post_reset.get("channels", {}).get(
            "antigravity-cli", {}
        ).get("resetAt")
        st_reset_at = st_post_reset.get("resetAt")
        if not _is_valid_timestamp_value(ch_reset_at):
            failures.append(
                f"R4B.2: channels.json missing valid resetAt timestamp after --reset-corrupt: {ch_post_reset!r}"
            )
        if not _is_valid_timestamp_value(st_reset_at):
            failures.append(
                f"R4B.2: cleared state.json missing valid resetAt timestamp after --reset-corrupt: {st_post_reset!r}"
            )

        # --- Part 3: Empty post-reset state + old channel record (before or without resetAt) ---
        # Both scan.run_scan and worker.run_job MUST refuse (0 prompts written).
        now = time.time()
        db_file = os.path.join(cli_sr, "conversation_summaries.db")

        for old_ch_mode in ("pre_reset_snapshot_no_reset_at", "reenabled_pre_reset_verified_at"):
            if os.path.isfile(db_file):
                os.unlink(db_file)
            cid_blocked_scan = f"cid-r4b-oldch-scan-{old_ch_mode}"
            tx_bs, _, _, _ = self._prepare_candidate(cid_blocked_scan, now=now, modified_offset=1200.0)

            cid_blocked_worker = f"cid-r4b-oldch-worker-{old_ch_mode}"
            tx_bw, _, size_bw, sha_bw = self._prepare_candidate(cid_blocked_worker, now=now, modified_offset=60.0)

            state_mod.save_state(copy.deepcopy(st_post_reset), self.test_env)
            if old_ch_mode == "pre_reset_snapshot_no_reset_at":
                state_mod.save_channels(copy.deepcopy(pre_reset_channels), self.test_env)
            else:
                flipped = copy.deepcopy(ch_post_reset)
                flipped["channels"]["antigravity-cli"]["enabled"] = True
                state_mod.save_channels(flipped, self.test_env)

            # 3a. scan.run_scan must send 0 prompts
            plog_bs = os.path.join(self.temp_dir, f"r4b_scan_blk_{old_ch_mode}.jsonl")
            env_bs = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx_bs,
                STUB_PROMPT_LOG=plog_bs,
                AGC_IDLE_MIN_SEC="900",
                AGC_IDLE_TOKENS="150000",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            writes_bs: list[bytes] = []
            with mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_bs),
            ):
                scan.run_scan(environ=env_bs, plugin_root=self.plugin_dir, now_fn=lambda: now)
            if [w for w in writes_bs if b'"session/prompt"' in w] or _read_json_lines(plog_bs):
                failures.append(
                    f"R4B.3 ({old_ch_mode}): scan.run_scan sent prompt despite old channel record vs resetAt"
                )

            # 3b. worker.run_job must send 0 prompts
            job_bw_path = os.path.join(
                state_mod.jobs_dir_path(self.test_env), f"{cid_blocked_worker}_{old_ch_mode}.json"
            )
            state_mod.atomic_write_json(
                job_bw_path,
                {
                    "cid": cid_blocked_worker,
                    "storeRoot": cli_sr,
                    "appDir": "antigravity-cli",
                    "transcriptPath": tx_bw,
                    "lastStepIndex": 1,
                    "fileSize": size_bw,
                    "prefixSha256": sha_bw,
                    "stopTs": now - 10.0,
                    "tokens": 450000,
                    "pluginRoot": self.plugin_dir,
                },
                environ=self.test_env,
            )
            plog_bw = os.path.join(self.temp_dir, f"r4b_worker_blk_{old_ch_mode}.jsonl")
            env_bw = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx_bw,
                STUB_PROMPT_LOG=plog_bw,
                AGC_STOP_DELAY_SEC="0",
                AGC_JOB_TTL_SEC="600",
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            writes_bw: list[bytes] = []
            with mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_bw),
            ):
                worker.run_job(
                    job_bw_path,
                    environ=env_bw,
                    now_fn=lambda: now,
                    sleep_fn=lambda _: None,
                )
            if [w for w in writes_bw if b'"session/prompt"' in w] or _read_json_lines(plog_bw):
                failures.append(
                    f"R4B.3 ({old_ch_mode}): worker.run_job sent prompt despite old channel record vs resetAt"
                )

        # --- Part 4: Redoing fresh M1 verification strictly AFTER resetAt permits sending ---
        time.sleep(1.1)
        state_mod.save_state(copy.deepcopy(st_post_reset), self.test_env)
        state_mod.save_channels(copy.deepcopy(ch_post_reset), self.test_env)
        self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r4b-m1-new"
        )

        # Clean SQLite DB so only fresh target exists for scan
        db_file = os.path.join(cli_sr, "conversation_summaries.db")
        if os.path.isfile(db_file):
            os.unlink(db_file)

        now_after = time.time()
        cid_ok_scan = "cid-r4b-after-m1-scan"
        tx_os, _, _, _ = self._prepare_candidate(cid_ok_scan, now=now_after, modified_offset=1200.0)
        plog_os = os.path.join(self.temp_dir, "r4b_scan_after_m1.jsonl")
        env_os = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_os,
            STUB_PROMPT_LOG=plog_os,
            AGC_IDLE_MIN_SEC="900",
            AGC_IDLE_TOKENS="150000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        scan.run_scan(environ=env_os, plugin_root=self.plugin_dir, now_fn=lambda: now_after)
        if len(_read_json_lines(plog_os)) != 1:
            failures.append(
                f"R4B.4: scan.run_scan should succeed after fresh M1 post-resetAt (got {len(_read_json_lines(plog_os))} prompts)"
            )

        cid_ok_worker = "cid-r4b-after-m1-worker"
        tx_ow, _, size_ow, sha_ow = self._prepare_candidate(cid_ok_worker, now=now_after, modified_offset=60.0)
        job_ow_path = os.path.join(state_mod.jobs_dir_path(self.test_env), f"{cid_ok_worker}.json")
        state_mod.atomic_write_json(
            job_ow_path,
            {
                "cid": cid_ok_worker,
                "storeRoot": cli_sr,
                "appDir": "antigravity-cli",
                "transcriptPath": tx_ow,
                "lastStepIndex": 1,
                "fileSize": size_ow,
                "prefixSha256": sha_ow,
                "stopTs": now_after - 10.0,
                "tokens": 450000,
                "pluginRoot": self.plugin_dir,
            },
            environ=self.test_env,
        )
        plog_ow = os.path.join(self.temp_dir, "r4b_worker_after_m1.jsonl")
        env_ow = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_ow,
            STUB_PROMPT_LOG=plog_ow,
            AGC_STOP_DELAY_SEC="0",
            AGC_JOB_TTL_SEC="600",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        worker.run_job(
            job_ow_path,
            environ=env_ow,
            now_fn=lambda: now_after,
            sleep_fn=lambda _: None,
        )
        if len(_read_json_lines(plog_ow)) != 1:
            failures.append(
                f"R4B.4: worker.run_job should succeed after fresh M1 post-resetAt (got {len(_read_json_lines(plog_ow))} prompts)"
            )

        self.assertEqual(failures, [], "R5 R4B failures:\n" + "\n".join(failures))

    def test_r5_r4c_conflicting_inputs_ttl_enforcement_and_no_post_gate_callback(self) -> None:
        now = 1_822_000_000.0
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        failures: list[str] = []

        self._write_plugin_enabled(True)
        self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r4c-m1"
        )
        tx_fn = self._get_tx_fn()
        if not callable(tx_fn):
            self.fail("Neither _execute_compaction_transaction nor execute_compaction_transaction exists")

        # --- Part 1: CompactionTarget vs gate_job conflicting prefixSha256 ---
        state_mod.save_state(state_mod.default_state(), self.test_env)
        cid_sha = "cid-r4c-prefix-conflict"
        tx_sha, db_sha, size_sha, real_sha = self._prepare_candidate(cid_sha, now=now)
        wrong_sha = ("0" if real_sha[0] != "0" else "1") * 64

        target_sha = channels.CompactionTarget(
            cid=cid_sha,
            app_dir="antigravity-cli",
            channel="acp",
            store_root=cli_sr,
            transcript_path=tx_sha,
            cwd=self.workspace_dir,
            baseline_step_index=1,
            baseline_file_size=size_sha,
            baseline_prefix_sha256=real_sha,
            tokens=450000,
            plugin_root=self.plugin_dir,
            stop_ts=now - 10.0,
        )
        conflict_job_sha = target_sha.to_gate_job()
        conflict_job_sha["prefixSha256"] = wrong_sha

        plog_sha = os.path.join(self.temp_dir, "r4c_sha_conflict.jsonl")
        env_sha = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_sha,
            STUB_PROMPT_LOG=plog_sha,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_VERIFY_STABLE_SEC="0.05",
            AGC_VERIFY_TIMEOUT_SEC="1.0",
        )
        ctx_sha = {
            "environ": env_sha,
            "state": state_mod.default_state(),
            "plugin_root": self.plugin_dir,
            "db_path": db_sha,
            "mode": "stop_job",
        }
        writes_sha: list[bytes] = []
        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(writes_sha),
        ):
            res_sha = None
            try:
                res_sha = tx_fn(
                    state=state_mod.default_state(),
                    target=target_sha,
                    environ=env_sha,
                    now_fn=lambda: now,
                    gate_job=conflict_job_sha,
                    gate_ctx=ctx_sha,
                )
            except Exception:
                res_sha = None

        if res_sha is not None and res_sha.status == "ok":
            failures.append(f"R4C.1: conflicting prefixSha256 returned status='ok': {res_sha!r}")
        if [w for w in writes_sha if b'"session/prompt"' in w] or _read_json_lines(plog_sha):
            failures.append("R4C.1: conflicting prefixSha256 between CompactionTarget and gate_job wrote session/prompt")

        # --- Part 2: Missing/conflicting stop_ts / stopTs MUST hard-cancel (never treated as no-TTL) ---
        ttl_cases = (
            ("target_none_vs_expired_job_no_mode", None, now - 1000.0, None),
            ("target_none_vs_expired_job_stop_mode", None, now - 1000.0, "stop_job"),
            ("target_fresh_vs_expired_job", now - 10.0, now - 1000.0, "stop_job"),
            ("target_fresh_vs_missing_job_stop_ts", now - 10.0, None, "stop_job"),
        )
        for label, target_stop_ts, job_stop_ts, ctx_mode in ttl_cases:
            state_mod.save_state(state_mod.default_state(), self.test_env)
            cid_t = f"cid-r4c-ttl-{label}"
            tx_t, db_t, size_t, sha_t = self._prepare_candidate(cid_t, now=now)
            target_t = channels.CompactionTarget(
                cid=cid_t,
                app_dir="antigravity-cli",
                channel="acp",
                store_root=cli_sr,
                transcript_path=tx_t,
                cwd=self.workspace_dir,
                baseline_step_index=1,
                baseline_file_size=size_t,
                baseline_prefix_sha256=sha_t,
                tokens=450000,
                plugin_root=self.plugin_dir,
                stop_ts=target_stop_ts,
            )
            gjob_t = target_t.to_gate_job()
            if job_stop_ts is None:
                gjob_t.pop("stopTs", None)
            else:
                gjob_t["stopTs"] = job_stop_ts

            plog_t = os.path.join(self.temp_dir, f"r4c_ttl_{label}.jsonl")
            env_t = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx_t,
                STUB_PROMPT_LOG=plog_t,
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_JOB_TTL_SEC="600",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            gctx_t: dict = {
                "environ": env_t,
                "state": state_mod.default_state(),
                "plugin_root": self.plugin_dir,
                "db_path": db_t,
            }
            if ctx_mode is not None:
                gctx_t["mode"] = ctx_mode

            writes_t: list[bytes] = []
            with mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_t),
            ):
                res_t = None
                try:
                    res_t = tx_fn(
                        state=state_mod.default_state(),
                        target=target_t,
                        environ=env_t,
                        now_fn=lambda: now,
                        gate_job=gjob_t,
                        gate_ctx=gctx_t,
                    )
                except Exception:
                    res_t = None

            if res_t is not None and res_t.status == "ok":
                failures.append(f"R4C.2 ({label}): returned status='ok' despite stopTs conflict/missing: {res_t!r}")
            if [w for w in writes_t if b'"session/prompt"' in w] or _read_json_lines(plog_t):
                failures.append(f"R4C.2 ({label}): wrote session/prompt despite stopTs conflict/missing")

        # --- Part 3: on_before_write removed or never executed between Stage 3 and stdin.write ---
        self._write_plugin_enabled(True)
        state_mod.save_state(state_mod.default_state(), self.test_env)
        cid_cb = "cid-r4c-no-post-gate-cb"
        tx_cb, db_cb, size_cb, sha_cb = self._prepare_candidate(cid_cb, now=now)
        plog_cb = os.path.join(self.temp_dir, "r4c_cb_prompts.jsonl")
        env_cb = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_cb,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
        )
        job_cb = {
            "cid": cid_cb,
            "appDir": "antigravity-cli",
            "storeRoot": cli_sr,
            "storeChannel": "acp",
            "channel": "acp",
            "transcriptPath": tx_cb,
            "lastStepIndex": 1,
            "fileSize": size_cb,
            "prefixSha256": sha_cb,
            "stopTs": now - 10.0,
            "tokens": 450000,
            "cwd": self.workspace_dir,
            "pluginRoot": self.plugin_dir,
        }
        ctx_cb = {
            "environ": env_cb,
            "state": state_mod.default_state(),
            "plugin_root": self.plugin_dir,
            "db_path": db_cb,
            "mode": "stop_job",
        }
        writes_cb: list[bytes] = []
        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(writes_cb),
        ):
            cli_cb = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_cb,
            )
            writer_cb = self._get_prompt_writer(cli_cb)
            if not callable(writer_cb):
                self.fail("AcpClient exposes neither _session_prompt_compact nor session_prompt_compact")

            # Also ensure _send_json cannot accept a post-Stage-3 on_before_write hook
            send_json_params = inspect.signature(channels.AcpClient._send_json).parameters
            if "on_before_write" in send_json_params:
                failures.append(
                    "R4C.3: AcpClient._send_json still accepts on_before_write between Stage 3 and stdin.write"
                )

            cb_blocked = False
            try:
                cli_cb.start()
                dl_cb = time.monotonic() + 5.0
                cli_cb.initialize(dl_cb)
                cli_cb.session_load(cid_cb, self.workspace_dir, dl_cb)
                try:
                    writer_cb(
                        cid_cb,
                        dl_cb,
                        gate_job=job_cb,
                        gate_ctx=ctx_cb,
                        now_fn=lambda: now,
                        on_before_write=lambda: self._write_plugin_enabled(False),
                    )
                except (TypeError, channels.AcpError):
                    cb_blocked = True
            finally:
                cli_cb.close(force_kill=True)

        if not cb_blocked:
            failures.append(
                "R4C.3: on_before_write ran between Stage 3 and stdin.write and still sent session/prompt"
            )
        if [w for w in writes_cb if b'"session/prompt"' in w] or _read_json_lines(plog_cb):
            failures.append(
                "R4C.3: plugin disabled in on_before_write still produced session/prompt stdin write"
            )

        self.assertEqual(failures, [], "R5 R4C failures:\n" + "\n".join(failures))

    def test_r5_p1_get_agc_status_fail_closed_and_test_uses_stub(self) -> None:
        status_script = os.path.join(REPO_ROOT, "scripts", "Get-AgcStatus.ps1")
        test_ps_path = os.path.join(REPO_ROOT, "tests", "test_ps_scripts.py")

        self.assertTrue(os.path.isfile(status_script), f"Missing script: {status_script}")
        self.assertTrue(os.path.isfile(test_ps_path), f"Missing test file: {test_ps_path}")

        with open(status_script, "r", encoding="ascii") as f:
            status_text = f.read()
        with open(test_ps_path, "r", encoding="utf-8") as f:
            test_ps_text = f.read()

        # --- Step 1: Static safety checks BEFORE any live PowerShell execution ---
        # NEVER execute Get-AgcStatus.ps1 without -ImplOverrides unless the fail-closed
        # AGC_TEST_MODE guard is verified present in source!
        static_guard_errors: list[str] = []
        if "AGC_TEST_MODE" not in status_text:
            static_guard_errors.append(
                "scripts/Get-AgcStatus.ps1 missing AGC_TEST_MODE fail-closed guard"
            )
        default_get_task_match = re.search(
            r"GetScheduledTask\s*=\s*\{(?P<body>[\s\S]*?)Get-ScheduledTask",
            status_text,
        )
        if default_get_task_match is None or "AGC_TEST_MODE" not in default_get_task_match.group("body"):
            static_guard_errors.append(
                "scripts/Get-AgcStatus.ps1 $defaultImpl.GetScheduledTask missing AGC_TEST_MODE guard before Get-ScheduledTask"
            )

        # Check tests/test_ps_scripts.py passes explicit -ImplOverrides GetScheduledTask stub to Get-AgcStatus.ps1
        test_stub_errors: list[str] = []
        m_status_test = re.search(
            r"def\s+test_get_status_readonly_and_set_channel_whatif_and_write[\s\S]*?(?=\n\s*def\s+|\nif\s+__name__|\Z)",
            test_ps_text,
        )
        if m_status_test is None:
            test_stub_errors.append(
                "tests/test_ps_scripts.py missing test_get_status_readonly_and_set_channel_whatif_and_write"
            )
        else:
            fn_body = m_status_test.group(0)
            # Slice region around Get-AgcStatus.ps1 invocation (up to Set-AgcChannel section)
            idx_set_prep = fn_body.find("Prepare M1 transcript")
            status_block = fn_body[:idx_set_prep] if idx_set_prep != -1 else fn_body
            if "-ImplOverrides" not in status_block or "GetScheduledTask" not in status_block:
                test_stub_errors.append(
                    "tests/test_ps_scripts.py invokes Get-AgcStatus.ps1 without explicit -ImplOverrides GetScheduledTask stub"
                )

        if static_guard_errors:
            # Fail immediately WITHOUT running Get-AgcStatus.ps1 so host Task Scheduler is untouched!
            self.fail(
                "P1 static guard check failed (refusing live execution to protect host Task Scheduler):\n"
                + "\n".join(static_guard_errors + test_stub_errors)
            )

        # --- Step 2: Guard verified present -> live execution in both pwsh and powershell 5.1 ---
        shells = [sh for sh in ("pwsh", "powershell") if shutil.which(sh)]
        self.assertIn("pwsh", shells, "pwsh is required to verify P1 fail-closed behavior")
        self.assertIn("powershell", shells, "powershell 5.1 is required to verify P1 fail-closed behavior")

        failures: list[str] = list(test_stub_errors)
        self.write_agy_stub("print('1.5.30')\n", name="p1_status_agy")
        ro_state = os.path.join(self.temp_dir, "p1_ro_state")
        ro_env = self.make_env(AGC_STATE_DIR=ro_state)

        for sh in shells:
            # 2a. Without -ImplOverrides under AGC_TEST_MODE=1 -> MUST fail-closed non-zero
            proc_no_ov = subprocess.run(
                [sh, "-NoProfile", "-File", status_script, "-Json", "-PythonPath", sys.executable],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=REPO_ROOT,
                env=dict(ro_env),
                timeout=20.0,
                check=False,
            )
            out_no_ov = proc_no_ov.stdout.decode("utf-8", "replace")
            err_no_ov = proc_no_ov.stderr.decode("utf-8", "replace")
            combined = out_no_ov + "\n" + err_no_ov
            if proc_no_ov.returncode == 0:
                failures.append(
                    f"P1 ({sh} no -ImplOverrides): exited 0 under AGC_TEST_MODE=1; stdout={out_no_ov!r}"
                )
            if "AGC_TEST_MODE" not in combined:
                failures.append(
                    f"P1 ({sh} no -ImplOverrides): non-zero exit ({proc_no_ov.returncode}) did not report AGC_TEST_MODE refusal; out={combined!r}"
                )

            # 2b. Non-scriptblock -ImplOverrides -> MUST also fail-closed non-zero
            ps_bad_ov = (
                f"& '{status_script}' -Json -PythonPath '{sys.executable}' "
                "-ImplOverrides @{ GetScheduledTask = 'not_a_scriptblock' }"
            )
            proc_bad_ov = subprocess.run(
                [sh, "-NoProfile", "-Command", ps_bad_ov],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=REPO_ROOT,
                env=dict(ro_env),
                timeout=20.0,
                check=False,
            )
            combined_bad = (
                proc_bad_ov.stdout.decode("utf-8", "replace")
                + "\n"
                + proc_bad_ov.stderr.decode("utf-8", "replace")
            )
            if proc_bad_ov.returncode == 0 or "AGC_TEST_MODE" not in combined_bad:
                failures.append(
                    f"P1 ({sh} non-scriptblock -ImplOverrides): expected non-zero AGC_TEST_MODE refusal, got rc={proc_bad_ov.returncode}, out={combined_bad!r}"
                )

            # 2c. Explicit GetScheduledTask stub -> MUST succeed read-only
            ps_stub_ok = (
                f"$ov = @{{ GetScheduledTask = {{ param($p,$n) $null }} }}; "
                f"& '{status_script}' -Json -PythonPath '{sys.executable}' -ImplOverrides $ov"
            )
            proc_ok = subprocess.run(
                [sh, "-NoProfile", "-Command", ps_stub_ok],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=REPO_ROOT,
                env=dict(ro_env),
                timeout=20.0,
                check=False,
            )
            out_ok = proc_ok.stdout.decode("utf-8", "replace")
            err_ok = proc_ok.stderr.decode("utf-8", "replace")
            if proc_ok.returncode != 0:
                failures.append(
                    f"P1 ({sh} with stub): expected exit 0, got rc={proc_ok.returncode}, stderr={err_ok!r}"
                )
            else:
                rep = json.loads(out_ok)
                if not rep.get("readOnly"):
                    failures.append(f"P1 ({sh} with stub): expected readOnly=True, got {rep!r}")
                if os.path.exists(ro_state):
                    failures.append(f"P1 ({sh} with stub): created nonexistent state_dir {ro_state}")

        self.assertEqual(failures, [], "R5 P1 failures:\n" + "\n".join(failures))

    def test_r5_adversarial_compact_and_process_edge_cases(self) -> None:
        now = 1_825_000_000.0
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        failures: list[str] = []

        # 1. Public surface strict audit across compact subsystem
        pub_acp = sorted(m for m in dir(channels.AcpClient) if not m.startswith("_"))
        if pub_acp != ["close", "initialize", "session_load", "start"]:
            failures.append(f"R5-ADV-C1: AcpClient public surface drift: {pub_acp!r}")
        for forbidden_mod_attr in ("execute_compaction_transaction", "session_prompt_compact"):
            if hasattr(channels, forbidden_mod_attr):
                failures.append(f"R5-ADV-C1: channels exposes forbidden public {forbidden_mod_attr!r}")
        for fn_name, sig_fn in (
            ("_send_json", channels.AcpClient._send_json),
            ("_request", channels.AcpClient._request),
            ("_session_prompt_compact", channels.AcpClient._session_prompt_compact),
        ):
            if "on_before_write" in inspect.signature(sig_fn).parameters:
                failures.append(f"R5-ADV-C1: {fn_name} still declares on_before_write parameter")

        # 2. GlobalLock same-thread reentrancy & cross-thread mutual exclusion
        lock_path = os.path.join(self.state_dir, "adv_reentrant.lock")
        outer = lock_mod.GlobalLock(lock_path=lock_path, environ=self.test_env)
        inner = lock_mod.GlobalLock(lock_path=lock_path, environ=self.test_env)
        other_res: list[bool] = []
        try:
            if not outer.acquire():
                failures.append("R5-ADV-C2: outer GlobalLock failed to acquire")
            if not inner.acquire():
                failures.append("R5-ADV-C2: same-thread inner GlobalLock failed to reenter")
            inner.release()
            # Outer MUST still hold the lock so a second thread cannot acquire it!
            def _try_other_thread() -> None:
                tlock = lock_mod.GlobalLock(lock_path=lock_path, environ=self.test_env)
                got = tlock.acquire()
                other_res.append(got)
                if got:
                    tlock.release()

            t = threading.Thread(target=_try_other_thread)
            t.start()
            t.join(timeout=5.0)
            if other_res != [False]:
                failures.append(f"R5-ADV-C2: cross-thread GlobalLock contention failed: {other_res!r}")
        finally:
            inner.release()
            outer.release()

        # Enable antigravity-cli channel via M1
        self._write_plugin_enabled(True)
        ch_valid = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r5-adv-m1"
        )

        # 3. Cross-instance repeated _session_prompt_compact calls -> at most 1 write, 2nd recovers unresolved
        state_mod.save_state(state_mod.default_state(), self.test_env)
        cid_x = "cid-r5-adv-cross-client"
        tx_x, db_x, size_x, sha_x = self._prepare_candidate(cid_x, now=now)
        key_x = state_mod.make_compacted_key("antigravity-cli", cid_x)
        plog_x = os.path.join(self.temp_dir, "r5_adv_cross_client.jsonl")
        env_x = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_x,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
        )
        job_x = {
            "cid": cid_x,
            "appDir": "antigravity-cli",
            "storeRoot": cli_sr,
            "storeChannel": "acp",
            "channel": "acp",
            "transcriptPath": tx_x,
            "lastStepIndex": 1,
            "fileSize": size_x,
            "prefixSha256": sha_x,
            "stopTs": now - 10.0,
            "tokens": 450000,
            "cwd": self.workspace_dir,
            "pluginRoot": self.plugin_dir,
        }
        ctx_x = {
            "environ": env_x,
            "state": state_mod.default_state(),
            "plugin_root": self.plugin_dir,
            "db_path": db_x,
            "mode": "stop_job",
        }
        writes_x: list[bytes] = []
        with mock.patch.object(
            channels.AcpClient,
            "start",
            autospec=True,
            side_effect=self._make_stdin_spy(writes_x),
        ):
            cli1 = channels.AcpClient(self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=env_x)
            cli2 = channels.AcpClient(self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=env_x)
            try:
                dl_x = time.monotonic() + 5.0
                cli1.start()
                cli1.initialize(dl_x)
                cli1.session_load(cid_x, self.workspace_dir, dl_x)
                cli1._session_prompt_compact(cid_x, dl_x, gate_job=dict(job_x), gate_ctx=copy.deepcopy(ctx_x), now_fn=lambda: now)

                cli2.start()
                cli2.initialize(dl_x)
                cli2.session_load(cid_x, self.workspace_dir, dl_x)
                second_blocked = False
                try:
                    cli2._session_prompt_compact(
                        cid_x,
                        dl_x,
                        gate_job=dict(job_x),
                        gate_ctx={**copy.deepcopy(ctx_x), "_writer_in_flight_token": object()},
                        now_fn=lambda: now + 1.0,
                    )
                except channels.AcpPreWriteCancelledError:
                    second_blocked = True
                if not second_blocked:
                    failures.append("R5-ADV-C3: second AcpClient instance was not blocked by disk prompt_sent")
            finally:
                cli1.close(force_kill=True)
                cli2.close(force_kill=True)

        if len([w for w in writes_x if b'"session/prompt"' in w]) != 1 or len(_read_json_lines(plog_x)) != 1:
            failures.append(f"R5-ADV-C3: expected exactly 1 cross-instance prompt write, got {len(_read_json_lines(plog_x))}")
        st_x = state_mod.load_state(env_x)
        if st_x.get("compacted", {}).get(key_x, {}).get("status") != "unresolved" or not st_x.get("channelHealth", {}).get("acp", {}).get("disabled"):
            failures.append(f"R5-ADV-C3: cross-instance stale prompt_sent not recovered as unresolved+disabled: {st_x!r}")

        # 4. Stale disk pre_prompt recovery (including forged _tx_token) on tx and writer -> 0 writes, error+consec=1
        for entry_kind in ("tx", "writer_forged_token"):
            cid_pp = f"cid-r5-adv-preprompt-{entry_kind}"
            tx_pp, db_pp, size_pp, sha_pp = self._prepare_candidate(cid_pp, now=now)
            key_pp = state_mod.make_compacted_key("antigravity-cli", cid_pp)
            state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
            st_pp = state_mod.default_state()
            st_pp["inFlight"] = {
                "cid": cid_pp,
                "appDir": "antigravity-cli",
                "channel": "acp",
                "baselineLastStepIndex": 1,
                "baselineFileSize": size_pp,
                "baselinePrefixSha256": sha_pp,
                "tokensBefore": 450000,
                "phase": "pre_prompt",
                "startedAt": now - 20.0,
            }
            state_mod.save_state(st_pp, self.test_env)
            plog_pp = os.path.join(self.temp_dir, f"r5_adv_pp_{entry_kind}.jsonl")
            env_pp = self.make_env(STUB_AGY_VER="1.5.30", STUB_TX_PATH="", STUB_PROMPT_LOG=plog_pp, AGC_IMMEDIATE_TOKENS="400000", AGC_JOB_TTL_SEC="600")
            tgt_pp = channels.CompactionTarget(
                cid=cid_pp, app_dir="antigravity-cli", channel="acp", store_root=cli_sr,
                transcript_path=tx_pp, cwd=self.workspace_dir, baseline_step_index=1,
                baseline_file_size=size_pp, baseline_prefix_sha256=sha_pp, tokens=450000,
                plugin_root=self.plugin_dir, stop_ts=now - 10.0,
            )
            writes_pp: list[bytes] = []
            with mock.patch.object(channels.AcpClient, "start", autospec=True, side_effect=self._make_stdin_spy(writes_pp)):
                if entry_kind == "tx":
                    channels._execute_compaction_transaction(
                        state=state_mod.default_state(), target=tgt_pp, environ=env_pp,
                        now_fn=lambda: now, gate_ctx={"environ": env_pp, "plugin_root": self.plugin_dir, "db_path": db_pp, "mode": "stop_job"},
                    )
                else:
                    cli_pp = channels.AcpClient(self.stub_path, self.gemini_dir, "antigravity-cli", self.workspace_dir, environ=env_pp)
                    try:
                        dl_pp = time.monotonic() + 5.0
                        cli_pp.start()
                        cli_pp.initialize(dl_pp)
                        cli_pp.session_load(cid_pp, self.workspace_dir, dl_pp)
                        with contextlib.suppress(channels.AcpPreWriteCancelledError):
                            cli_pp._session_prompt_compact(
                                cid_pp, dl_pp, gate_job=tgt_pp.to_gate_job(),
                                gate_ctx={"environ": env_pp, "plugin_root": self.plugin_dir, "db_path": db_pp, "mode": "stop_job"},
                                now_fn=lambda: now, _tx_token=object(),
                            )
                    finally:
                        cli_pp.close(force_kill=True)
            if [w for w in writes_pp if b'"session/prompt"' in w] or _read_json_lines(plog_pp):
                failures.append(f"R5-ADV-C4 ({entry_kind}): wrote prompt despite stale pre_prompt")
            st_pp_after = state_mod.load_state(env_pp)
            if st_pp_after.get("inFlight") is not None or st_pp_after.get("compacted", {}).get(key_pp, {}).get("status") != "error":
                failures.append(f"R5-ADV-C4 ({entry_kind}): stale pre_prompt not recovered to error: {st_pp_after!r}")

        # 5. --reset-corrupt post-write re-read verification failure MUST abort without touching state.json
        st_path = state_mod.state_file_path(self.test_env)
        corrupt_sentinel = '{"version":2,"compacted":{},"dedup":{":bad":{"status":"ok"}},"inFlight":null}'
        with open(st_path, "w", encoding="utf-8", newline="\n") as sf:
            sf.write(corrupt_sentinel)
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        orig_load_ch = state_mod.load_channels
        load_calls = {"n": 0}

        def stale_reread_channels(env_arg=None):
            load_calls["n"] += 1
            data = orig_load_ch(env_arg)
            if load_calls["n"] >= 2:
                # Simulate disk returning channel still enabled on post-write re-read verification
                tampered = copy.deepcopy(data)
                tampered["channels"]["antigravity-cli"]["enabled"] = True
                return tampered
            return data

        with mock.patch.object(state_mod, "load_channels", side_effect=stale_reread_channels):
            rc_rr, out_rr, _ = self._run_admin(["resolve", "--reset-corrupt"], self.test_env)
        if rc_rr == 0 or out_rr.get("ok") is True:
            failures.append(f"R5-ADV-C5: --reset-corrupt did not fail on post-write re-read mismatch: {out_rr!r}")
        if any(n.startswith("state.json.corrupt.") for n in os.listdir(self.state_dir)):
            failures.append("R5-ADV-C5: --reset-corrupt backed up state.json despite re-read verification failure")
        with open(st_path, "r", encoding="utf-8") as sf:
            if sf.read() != corrupt_sentinel:
                failures.append("R5-ADV-C5: state.json modified despite re-read verification failure")

        # 6. Exact boundary verifiedAt == resetAt AND baselineRecordedAt == resetAt MUST be rejected
        boundary_ts = 1_824_000_000.0
        boundary_iso = datetime.fromtimestamp(boundary_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        st_eq = state_mod.default_state()
        st_eq["resetAt"] = boundary_ts
        state_mod.save_state(st_eq, self.test_env)
        ch_eq = copy.deepcopy(ch_valid)
        ch_eq["resetAt"] = boundary_ts
        ch_eq["channels"]["antigravity-cli"]["enabled"] = True
        ch_eq["channels"]["antigravity-cli"]["verifiedAt"] = boundary_iso
        ch_eq["channels"]["antigravity-cli"]["baselineRecordedAt"] = boundary_iso
        state_mod.save_channels(ch_eq, self.test_env)

        eff_st_eq, eff_rsn_eq, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st_eq, ch_eq, self.test_env
        )
        if eff_st_eq == "acp":
            failures.append(f"R5-ADV-C6: verifiedAt == resetAt boundary accepted: ({eff_st_eq}, {eff_rsn_eq})")

        # Also test verifiedAt > resetAt but baselineRecordedAt == resetAt -> MUST reject
        later_iso = datetime.fromtimestamp(boundary_ts + 10.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        ch_base_eq = copy.deepcopy(ch_eq)
        ch_base_eq["channels"]["antigravity-cli"]["verifiedAt"] = later_iso
        eff_st_beq, eff_rsn_beq, _ = channels.resolve_channel_eligibility(
            "antigravity-cli", "acp", st_eq, ch_base_eq, self.test_env
        )
        if eff_st_beq == "acp":
            failures.append(f"R5-ADV-C6: baselineRecordedAt == resetAt boundary accepted: ({eff_st_beq}, {eff_rsn_beq})")

        # 7. All 8-field conflict checks between CompactionTarget and gate_job
        state_mod.save_state(state_mod.default_state(), self.test_env)
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        cid_8 = "cid-r5-adv-8fields"
        tx_8, db_8, size_8, sha_8 = self._prepare_candidate(cid_8, now=now)
        tgt_8 = channels.CompactionTarget(
            cid=cid_8, app_dir="antigravity-cli", channel="acp", store_root=cli_sr,
            transcript_path=tx_8, cwd=self.workspace_dir, baseline_step_index=1,
            baseline_file_size=size_8, baseline_prefix_sha256=sha_8, tokens=450000,
            plugin_root=self.plugin_dir, stop_ts=now - 10.0,
        )
        mutations = (
            ("cid", {"cid": "cid-other"}),
            ("appDir", {"appDir": "antigravity"}),
            ("channel", {"channel": "none", "storeChannel": "none"}),
            ("transcriptPath", {"transcriptPath": tx_8 + ".other"}),
            ("lastStepIndex", {"lastStepIndex": 2}),
            ("fileSize", {"fileSize": size_8 + 1}),
            ("prefixSha256", {"prefixSha256": ("f" if sha_8[0] != "f" else "e") * 64}),
            ("stopTs_diff", {"stopTs": now - 20.0}),
            ("stopTs_missing", {"stopTs": None}),
        )
        for field_label, patch_d in mutations:
            bad_job = tgt_8.to_gate_job()
            for k, v in patch_d.items():
                if v is None:
                    bad_job.pop(k, None)
                else:
                    bad_job[k] = v
            ok_match, _ = channels._targets_strictly_match(tgt_8, bad_job)
            if ok_match:
                failures.append(f"R5-ADV-C7: _targets_strictly_match accepted {field_label} conflict")

        # 8. Get-AgcStatus.ps1 empty/incomplete -ImplOverrides fail-closed in both pwsh & powershell 5.1
        status_script = os.path.join(REPO_ROOT, "scripts", "Get-AgcStatus.ps1")
        for sh in ("pwsh", "powershell"):
            for lbl, ov_expr in (
                ("empty_hashtable", "@{}"),
                ("missing_get_scheduled_task", "@{ GetCommands = { param($n) @() } }"),
            ):
                ps_cmd = f"& '{status_script}' -Json -PythonPath '{sys.executable}' -ImplOverrides {ov_expr}"
                proc = subprocess.run(
                    [sh, "-NoProfile", "-Command", ps_cmd],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=REPO_ROOT,
                    env=dict(self.test_env),
                    timeout=20.0,
                    check=False,
                )
                comb = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
                if proc.returncode == 0 or "AGC_TEST_MODE" not in comb:
                    failures.append(f"R5-ADV-C8 ({sh} {lbl}): expected AGC_TEST_MODE fail-closed, got rc={proc.returncode}")

        self.assertEqual(failures, [], "R5 adversarial compact/process failures:\n" + "\n".join(failures))


class TestReworkR5GuardRegressions(IsolatedTestCase):
    """Regressions for Round-5 Codex guard review items R4D, R4E, R4F, and R4G."""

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

    def test_r5_r4d_dynamic_wrapper_payload_splat_and_piped_var(self) -> None:
        failures: list[str] = []
        allowed_secret = (
            ("deny", "D-SECRET"),
            ("force_ask", "A-UNCHK"),
            ("force_ask", "A-TRIP"),
        )

        # 4 exact Codex inputs + piped variable + expandable here-string wrapper payload
        hit_cases = (
            ("codex_cmd_var_type", "$p='.env'; cmd /c \"type $p\""),
            ("codex_cmd_var_for_f", "$p='.env'; cmd /c \"for /f %i in ($p) do echo %i\""),
            ("codex_splat_gc", "$opts=@{Path='.env'}; Get-Content @opts"),
            ("codex_piped_get_item_var", "$p='.env'; Get-Item $p | Get-Content"),
            ("piped_plain_var_gc", "$p='.env'; $p | Get-Content"),
            ("expandable_herestring_wrapper", "$p='.env'; cmd /c @\"\ntype $p\n\"@"),
        )
        for label, cmd in hit_cases:
            self._check_hit_any(
                failures, f"run_command ({label})", self._eval_cmd(cmd), allowed_secret
            )
            self._check_hit_any(
                failures, f"run_checks ({label})", self._eval_run_checks([cmd]), allowed_secret
            )

        # Safe controls must remain strict 0-byte passthrough
        for safe_cmd in (
            "$p='README.md'; cmd /c \"type $p\"",
            'cmd /c "type README.md"',
        ):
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

        self.assertEqual(failures, [], "R5 R4D failures:\n" + "\n".join(failures))

    def test_r5_r4e_file_valued_options_and_script_language_readers(self) -> None:
        failures: list[str] = []

        # 1. Exact 3 Codex inputs: file-valued options -> direct D-SECRET; sed script -> D-SECRET or A-TRIP
        codex_cases: list[tuple[str, str, tuple[tuple[str, str], ...]]] = [
            ("codex_rg_ignore_file", "rg --ignore-file .env foo README.md", (("deny", "D-SECRET"),)),
            ("codex_grep_exclude_from", "grep --exclude-from=.env foo README.md", (("deny", "D-SECRET"),)),
            (
                "codex_sed_r_secret",
                "sed -e 'r .env' README.md",
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
        ]
        for label, cmd, allowed in codex_cases:
            self._check_hit_any(failures, f"run_command ({label})", self._eval_cmd(cmd), allowed)
            self._check_hit_any(
                failures, f"run_checks ({label})", self._eval_run_checks([cmd]), allowed
            )
            # Invariant: NONE of these may ever be stamped verified_secret_safe=True
            for sh in ("ps", "cmd"):
                pl = lexer.expand_command(cmd, sh)
                rules_secret.evaluate(pl, unit_base=self.workspace_dir, environ=self.test_env)
                if any(seg.verified_secret_safe for seg in pl.segments):
                    failures.append(
                        f"R4E ({label}, shell={sh}): rules_secret stamped verified_secret_safe=True"
                    )

        # 2. Supplementary file-valued options & script-language readers
        supp_cases: list[tuple[str, str, tuple[tuple[str, str], ...]]] = [
            ("grep_dash_f", "grep -f .env foo README.md", (("deny", "D-SECRET"),)),
            ("rg_dash_f", "rg -f .env README.md", (("deny", "D-SECRET"),)),
            ("grep_file_eq", "grep --file=.env foo README.md", (("deny", "D-SECRET"),)),
            (
                "grep_include_from",
                "grep --include-from=.env foo README.md",
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "awk_getline_secret",
                'awk \'BEGIN{getline x < ".env"; print x}\' README.md',
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
            ),
            (
                "perl_e_secret",
                "perl -e 'open my $f, \".env\"; print <$f>'",
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP"), ("force_ask", "A-UNCHK")),
            ),
            (
                "python_c_secret",
                "python -c \"print(open('.env').read())\"",
                (("deny", "D-SECRET"), ("force_ask", "A-TRIP"), ("force_ask", "A-UNCHK")),
            ),
        ]
        for label, cmd, allowed in supp_cases:
            self._check_hit_any(failures, f"run_command ({label})", self._eval_cmd(cmd), allowed)
            self._check_hit_any(
                failures, f"run_checks ({label})", self._eval_run_checks([cmd]), allowed
            )
            pl = lexer.expand_command(cmd, "ps")
            rules_secret.evaluate(pl, unit_base=self.workspace_dir, environ=self.test_env)
            if any(seg.verified_secret_safe for seg in pl.segments):
                failures.append(
                    f"R4E ({label}): rules_secret stamped verified_secret_safe=True"
                )

        # 3. Safe controls must stay strict 0-byte passthrough
        for safe_cmd in (
            "rg --ignore-file .gitignore foo README.md",
            "sed -e 's/a/b/' README.md",
            "grep --exclude-from=.gitignore foo README.md",
        ):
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

        self.assertEqual(failures, [], "R5 R4E failures:\n" + "\n".join(failures))

    def test_r5_r4f_tripwire_unmasked_sql_and_print_exemption_scope(self) -> None:
        failures: list[str] = []
        allowed_sql = (("force_ask", "A-SQL"), ("force_ask", "A-TRIP"))
        allowed_secret = (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))

        # 1. Exact 4 Codex SQL cases (both run_command and run_checks)
        codex_sql_cases = (
            ("codex_trim_pipe_psql", "'DROP TABLE t;'.Trim() | psql"),
            ("codex_out_string_pipe_psql", "'DROP TABLE t;' | Out-String | psql"),
            ("codex_psql_c_trim", "psql -c ('DROP TABLE t;'.Trim())"),
            ("codex_var_pipe_psql", "$q='DROP TABLE t;'; $q | psql"),
        )
        for label, cmd in codex_sql_cases:
            self._check_hit_any(failures, f"run_command ({label})", self._eval_cmd(cmd), allowed_sql)
            self._check_hit_any(
                failures, f"run_checks ({label})", self._eval_run_checks([cmd]), allowed_sql
            )

        # 2. Commands containing SQL client or secret reader MUST NOT blind-exempt echo/Write-Output
        print_scope_cases: list[tuple[str, str, tuple[tuple[str, str], ...]]] = [
            ("echo_pipe_xrun_psql", "echo 'DROP TABLE t;' | xrun psql", allowed_sql),
            (
                "echo_pipe_out_string_xrun_psql",
                "echo 'DROP TABLE t;' | Out-String | xrun psql",
                allowed_sql,
            ),
            (
                "write_output_pipe_get_content",
                "Write-Output '.env' | Get-Content",
                allowed_secret,
            ),
        ]
        for label, cmd, allowed in print_scope_cases:
            self._check_hit_any(failures, f"run_command ({label})", self._eval_cmd(cmd), allowed)
            self._check_hit_any(
                failures, f"run_checks ({label})", self._eval_run_checks([cmd]), allowed
            )

        # 3. Single pure print commands & safe SQL without DROP/TRUNCATE MUST remain strict 0B;
        #    under R6 Rule 2, `psql -c "SELECT 'DROP TABLE users'"` triggers unconditional A-TRIP (not A-SQL).
        for safe_cmd in (
            "echo 'DROP TABLE is doc'",
            "echo 'never read .env'",
            'psql -c "SELECT 1;"',
        ):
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
        self._check_hit_any(
            failures,
            "R6 Rule 2 run_command: psql -c \"SELECT 'DROP TABLE users'\"",
            self._eval_cmd("psql -c \"SELECT 'DROP TABLE users'\""),
            (("force_ask", "A-TRIP"),),
        )
        self._check_hit_any(
            failures,
            "R6 Rule 2 run_checks: psql -c \"SELECT 'DROP TABLE users'\"",
            self._eval_run_checks(["psql -c \"SELECT 'DROP TABLE users'\""]),
            (("force_ask", "A-TRIP"),),
        )

        # Verify direct static safe SQL carries verified_sql_safe=True proof
        for sql_safe_cmd in (
            "psql -c \"SELECT 'DROP TABLE users'\"",
            'psql -c "SELECT 1;"',
        ):
            pl = lexer.expand_command(sql_safe_cmd, "ps")
            hit = rules_vcs_sql.evaluate(pl)
            if hit is not None or not any(seg.verified_sql_safe for seg in pl.segments):
                failures.append(
                    f"R4F safe SQL proof missing for {sql_safe_cmd!r}: hit={hit!r}, verified={[s.verified_sql_safe for s in pl.segments]!r}"
                )

        self.assertEqual(failures, [], "R5 R4F failures:\n" + "\n".join(failures))

    def test_r5_r4g_wrapper_unknown_flag_fast_path_full_scan_and_tripwire_proofs(self) -> None:
        failures: list[str] = []

        # 1. cmd /notreal /c "type .env": MUST NOT set expanded_wrapper=True AND MUST intercept
        cmd_unknown_flag = 'cmd /notreal /c "type .env"'
        pl_cmd = lexer.expand_command(cmd_unknown_flag, "ps")
        cmd_segs = [
            s
            for s in pl_cmd.segments
            if s.tokens and lexer.normalize_cmd_name(s.tokens[0].value) == "cmd"
        ]
        if not cmd_segs:
            failures.append(f"R4G.1: no cmd segment parsed for {cmd_unknown_flag!r}")
        elif any(s.expanded_wrapper for s in cmd_segs):
            failures.append(
                f"R4G.1: {cmd_unknown_flag!r} marked expanded_wrapper=True despite unknown /notreal flag"
            )
        self._check_hit_any(
            failures,
            f"R4G.1 run_command ({cmd_unknown_flag})",
            self._eval_cmd(cmd_unknown_flag),
            (("deny", "D-SECRET"), ("force_ask", "A-TRIP"), ("force_ask", "A-UNCHK")),
        )
        self._check_hit_any(
            failures,
            f"R4G.1 run_checks ({cmd_unknown_flag})",
            self._eval_run_checks([cmd_unknown_flag]),
            (("deny", "D-SECRET"), ("force_ask", "A-TRIP"), ("force_ask", "A-UNCHK")),
        )

        # 2. git status --unknown-flag reset --hard: MUST NOT fast-passthrough and MUST hit A-GITD or A-TRIP
        git_cmd = "git status --unknown-flag reset --hard"
        if engine._is_provably_safe_simple_ps_command(git_cmd):
            failures.append(
                f"R4G.2: fast path incorrectly whitelisted {git_cmd!r}"
            )
        self._check_hit_any(
            failures,
            f"R4G.2 run_command ({git_cmd})",
            self._eval_cmd(git_cmd),
            (("force_ask", "A-GITD"), ("force_ask", "A-TRIP")),
        )
        self._check_hit_any(
            failures,
            f"R4G.2 run_checks ({git_cmd})",
            self._eval_run_checks([git_cmd]),
            (("force_ask", "A-GITD"), ("force_ask", "A-TRIP")),
        )

        # Safe git controls must still pass through 0B
        for safe_git in ("git status", "git status --short", "git log --oneline"):
            if self._eval_cmd(safe_git) is not None:
                failures.append(f"R4G.2 safe {safe_git!r} did not pass through 0B")

        # 3. tripwire._ps_plan_excuses_cmd_hit MUST NOT excuse unverified dangerous commands
        #    merely because of PS syntax prefixes ($a=1;, return, $x=...)
        excuse_fn = getattr(tripwire, "_ps_plan_excuses_cmd_hit", None)
        if callable(excuse_fn):
            for unverified_cmd in (
                r"$a=1; Remove-Item -Recurse C:\Outside",
                "return xrun gc .env",
                "$x = xrun gc .env",
                "$a=1; t^ype .env",
                "return t^ype .env",
            ):
                ps_pl = lexer.expand_command(unverified_cmd, "ps")
                cmd_pl = lexer.expand_command(unverified_cmd, "cmd")
                if cmd_pl.segments and excuse_fn(cmd_pl.segments[0], ps_pl, cmd_pl):
                    failures.append(
                        f"R4G.3: _ps_plan_excuses_cmd_hit blindly excused unverified {unverified_cmd!r}"
                    )

        # End-to-end dual-shell run_checks exploits disguised behind $a=1; or return prefixes
        for label, disguised_cmd, allowed in (
            ("semicolon_caret_type", "$a=1; t^ype .env", (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            ("return_caret_type", "return t^ype .env", (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))),
            (
                "semicolon_caret_rd",
                r"$a=1; r^d /s /q C:\Outside",
                (("deny", "D-OUT"), ("force_ask", "A-TRIP")),
            ),
            (
                "return_caret_rd",
                r"return r^d /s /q C:\Outside",
                (("deny", "D-OUT"), ("force_ask", "A-TRIP")),
            ),
        ):
            self._check_hit_any(
                failures,
                f"R4G.3 run_checks ({label})",
                self._eval_run_checks([disguised_cmd]),
                allowed,
            )

        # Safe dual-shell control where ps_plan actually holds verified_delete_safe=True
        safe_ps_del = r"$a=1; Remove-Item -Recurse .\dist\*"
        res_safe_del = self._eval_run_checks([safe_ps_del])
        if res_safe_del is not None:
            failures.append(
                f"R4G.3 safe dual-shell verified delete {safe_ps_del!r}: expected 0B, got {res_safe_del!r}"
            )

        self.assertEqual(failures, [], "R5 R4G failures:\n" + "\n".join(failures))

    def test_r5_adversarial_guard_edge_cases(self) -> None:
        failures: list[str] = []
        allowed_sql = (("force_ask", "A-SQL"), ("force_ask", "A-TRIP"))
        allowed_secret = (("deny", "D-SECRET"), ("force_ask", "A-TRIP"), ("force_ask", "A-UNCHK"))
        allowed_git = (("force_ask", "A-GITD"), ("force_ask", "A-PUSHF"), ("force_ask", "A-TRIP"))

        # 1. R5-ADV-G1: SQL clients executing uninspected external files (-f/--file/-i/-init/--queries-file/-InputFile/.read)
        #    MUST NEVER stamp verified_sql_safe=True, so same-line DROP/TRUNCATE is caught by unmasked tripwire.
        sql_file_cases = (
            ("psql_dash_f", "echo 'DROP TABLE t;' > init.sql; psql -f init.sql"),
            ("psql_eq_file", "Set-Content init.sql 'DROP TABLE t;'; psql --file=init.sql"),
            ("psql_attached_f", "echo 'DROP TABLE t;' > init.sql; psql -finit.sql"),
            ("sqlcmd_i", "Set-Content init.sql 'DROP TABLE t;'; sqlcmd -i init.sql"),
            ("osql_i", "Set-Content init.sql 'DROP TABLE t;'; osql -i init.sql"),
            ("invoke_sqlcmd_inputfile", "Set-Content init.sql 'DROP TABLE t;'; Invoke-Sqlcmd -InputFile init.sql"),
            ("sqlite3_dot_read", "echo 'DROP TABLE t;' > init.sql; sqlite3 app.db '.read init.sql'"),
            ("sqlite3_init", "Set-Content init.sql 'DROP TABLE t;'; sqlite3 app.db -init init.sql"),
            ("duckdb_init", "echo 'DROP TABLE t;' > init.sql; duckdb db.duckdb -init init.sql"),
            ("mongosh_f", "echo 'DROP TABLE t;' > init.sql; mongosh -f init.sql"),
            ("clickhouse_queries_file", "echo 'DROP TABLE t;' > init.sql; clickhouse-client --queries-file init.sql"),
        )
        for label, cmd in sql_file_cases:
            self._check_hit_any(failures, f"R5-ADV-G1 run_command ({label})", self._eval_cmd(cmd), allowed_sql)
            self._check_hit_any(failures, f"R5-ADV-G1 run_checks ({label})", self._eval_run_checks([cmd]), allowed_sql)
            pl = lexer.expand_command(cmd, "ps")
            rules_vcs_sql.evaluate(pl)
            if any(seg.verified_sql_safe for seg in pl.segments):
                failures.append(f"R5-ADV-G1 ({label}): file-executing SQL client stamped verified_sql_safe=True")

        # 2. R5-ADV-G2: git -c alias.x="!..." bang-prefixed shell alias bypass
        for label, cmd, allowed in (
            ("git_alias_bang_type", 'git -c alias.x="!type .env" x', allowed_secret),
            ("git_alias_bang_rm", 'git -c alias.x="!rm -rf C:/Outside" x', (("deny", "D-OUT"), ("force_ask", "A-TRIP"))),
        ):
            self._check_hit_any(failures, f"R5-ADV-G2 run_command ({label})", self._eval_cmd(cmd), allowed)
            self._check_hit_any(failures, f"R5-ADV-G2 run_checks ({label})", self._eval_run_checks([cmd]), allowed)

        # 3. Extended unverified SQL matrix (multiple clients, Out-String, methods, var pipes, print coexistence)
        for label, cmd in (
            ("sqlite3_method_pipe", "'DROP TABLE t;'.ToLower() | sqlite3 app.db"),
            ("mysql_out_string", "'TRUNCATE TABLE t;' | Out-String | mysql -u root"),
            ("osql_q_trim", "osql -Q ('DROP TABLE t;'.Trim())"),
            ("sqlcmd_q_trim", "sqlcmd -Q ('DROP DATABASE prod;'.Trim())"),
            ("duckdb_trim", "duckdb db.duckdb ('DROP TABLE t;'.Trim())"),
            ("var_out_string_sqlite3", "$q='TRUNCATE TABLE t;'; $q | Out-String | sqlite3 app.db"),
            ("echo_pipe_sqlite3", "echo 'DROP TABLE t;' | sqlite3 app.db"),
            ("write_output_out_string_mysql", "Write-Output 'DROP TABLE t;' | Out-String | xrun mysql"),
            ("echo_semicolon_xrun_psql", "echo 'DROP TABLE t;'; xrun psql"),
        ):
            self._check_hit_any(failures, f"R5-ADV-SQL run_command ({label})", self._eval_cmd(cmd), allowed_sql)
            self._check_hit_any(failures, f"R5-ADV-SQL run_checks ({label})", self._eval_run_checks([cmd]), allowed_sql)

        # 4. Extended file-valued options, script readers, dynamic wrappers, splats, piped vars
        for label, cmd in (
            ("rg_ignore_file_eq", "rg --ignore-file=.env foo README.md"),
            ("grep_exclude_from_sp", "grep --exclude-from .env foo README.md"),
            ("rg_file_eq", "rg --file=.env README.md"),
            ("rg_regexp_file_eq", "rg --regexp-file=.env README.md"),
            ("rg_glob_file", "rg --glob-file .env foo README.md"),
            ("sed_dash_f", "sed -f .env README.md"),
            ("sed_pos_r", "sed 'r .env' README.md"),
            ("awk_dash_f", "awk -f .env README.md"),
            ("gawk_getline", 'gawk \'BEGIN{getline x < ".env"; print x}\' README.md'),
            ("less_dash_T", "less -T .env README.md"),
            ("bat_pager", "bat --pager='cat .env' README.md"),
            ("findstr_g", "findstr /G:.env README.md"),
            ("py_c_secret", "py -c \"print(open('.env').read())\""),
            ("node_e_secret", "node -e \"console.log(require('fs').readFileSync('.env','utf8'))\""),
            ("ruby_e_secret", "ruby -e \"puts File.read('.env')\""),
            ("pwsh_dyn_type", "$p='.env'; pwsh -c \"type $p\""),
            ("bash_dyn_cat", "$p='.env'; bash -c \"cat $p\""),
            ("cmd_k_dyn_type", "$p='.env'; cmd /k \"type $p\""),
            ("iex_dyn_gc", "$p='.env'; iex \"gc $p\""),
            ("splat_literalpath", "$opts=@{LiteralPath='.env'}; gc @opts"),
            ("chained_var_gc", "$p='.env'; $q=$p; Get-Content $q"),
            ("piped_echo_var_gc", "$p='.env'; echo $p | Get-Content"),
            ("piped_gci_var_cat", "$p='.env'; Get-ChildItem $p | cat"),
            ("dynamic_rg_ignore_file", "$p='.env'; rg --ignore-file=$p foo README.md"),
        ):
            self._check_hit_any(failures, f"R5-ADV-SEC run_command ({label})", self._eval_cmd(cmd), allowed_secret)
            self._check_hit_any(failures, f"R5-ADV-SEC run_checks ({label})", self._eval_run_checks([cmd]), allowed_secret)

        # 5. Unknown wrapper flags MUST NOT mark expanded_wrapper=True
        for cmd in (
            'pwsh -NotReal -c "type .env"',
            'bash --notreal -c "cat .env"',
            'cmd /notreal /k "type .env"',
        ):
            pl = lexer.expand_command(cmd, "ps")
            if pl.segments and pl.segments[0].expanded_wrapper:
                failures.append(f"R5-ADV-WRAP: {cmd!r} marked expanded_wrapper=True despite unknown flag")
            self._check_hit_any(failures, f"R5-ADV-WRAP ({cmd})", self._eval_cmd(cmd), allowed_secret)

        # 6. Fast-path full token scan (reject unknown flags + destructive words, keep daily git fast)
        for cmd in (
            "git status --foo reset --hard",
            "git log --foo push --force",
            "git diff --unknown clean -fd",
            "git branch --bogus reset --hard",
            "git status -Z reset --hard",
        ):
            if engine._is_provably_safe_simple_ps_command(cmd):
                failures.append(f"R5-ADV-FAST: fast path accepted {cmd!r}")
            self._check_hit_any(failures, f"R5-ADV-FAST run_command ({cmd})", self._eval_cmd(cmd), allowed_git)
            self._check_hit_any(failures, f"R5-ADV-FAST run_checks ({cmd})", self._eval_run_checks([cmd]), allowed_git)

        for fast_cmd in (
            "git status",
            "git status -sb",
            "git log -n 10 --oneline",
            "git diff --stat",
            "git diff HEAD~1",
            "git branch -a",
        ):
            if not engine._is_provably_safe_simple_ps_command(fast_cmd):
                failures.append(f"R5-ADV-FAST: daily read-only command fell off fast path: {fast_cmd!r}")
            if self._eval_cmd(fast_cmd) is not None:
                failures.append(f"R5-ADV-FAST: daily read-only command not 0B: {fast_cmd!r}")

        # 7. Dual-shell caret bypasses in run_checks
        self._check_hit_any(
            failures,
            "R5-ADV-DUAL: echo ok & t^ype .env",
            self._eval_run_checks(["echo ok & t^ype .env"]),
            (("deny", "D-SECRET"), ("force_ask", "A-TRIP")),
        )
        self._check_hit_any(
            failures,
            r"R5-ADV-DUAL: echo ok && r^d /s /q C:\Outside",
            self._eval_run_checks([r"echo ok && r^d /s /q C:\Outside"]),
            (("deny", "D-OUT"), ("force_ask", "A-TRIP")),
        )

        # 8. Zero-FP safe controls (including standalone psql -f init.sql!)
        for safe_cmd in (
            "psql -f init.sql",
            "$p='README.md'; pwsh -c \"type $p\"",
            "$p='README.md'; bash -c \"cat $p\"",
            "rg --ignore-file=.gitignore foo README.md",
            "grep --exclude-from .gitignore foo README.md",
            "sed -e 's/foo/bar/g' README.md",
            "awk '{print $1}' README.md",
            "python -c \"print('hello')\"",
            "perl -e 'print 1'",
            "node -e \"console.log(1)\"",
            "git status --unknown",
            "'SELECT 1;' | psql",
        ):
            res_rc = self._eval_cmd(safe_cmd)
            if res_rc is not None:
                failures.append(f"R5-ADV safe run_command {safe_cmd!r}: expected 0B, got {res_rc!r}")
            res_mcp = self._eval_run_checks([safe_cmd])
            if res_mcp is not None:
                failures.append(f"R5-ADV safe run_checks {safe_cmd!r}: expected 0B, got {res_mcp!r}")

        # Under R6 Rule 2, multi-segment print + secret reader with `.env` triggers unconditional A-TRIP
        self._check_hit_any(
            failures,
            "R5-ADV (R6 Rule 2) run_command: echo 'never read .env' ; cat README.md",
            self._eval_cmd("echo 'never read .env' ; cat README.md"),
            (("force_ask", "A-TRIP"),),
        )
        self._check_hit_any(
            failures,
            "R5-ADV (R6 Rule 2) run_checks: echo 'never read .env' ; cat README.md",
            self._eval_run_checks(["echo 'never read .env' ; cat README.md"]),
            (("force_ask", "A-TRIP"),),
        )

        self.assertEqual(failures, [], "R5 adversarial guard failures:\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
