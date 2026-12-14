"""Stage-4 Round-6 Rework Regression Tests (Codex review items R5A-R5E + G2/G9 perf split).

Every test class inherits tests._helpers.IsolatedTestCase and strictly obeys safety
boundaries: explicit AGC_TEST_MODE=1, zero host ~/.gemini access, zero real agy.exe or
language_server.exe execution, zero real Windows Task Scheduler access, and SQLite ?mode=ro.
"""

from __future__ import annotations

import ast
import builtins
import contextlib
import copy
from datetime import datetime, timezone
import errno
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import textwrap
import time
from types import MappingProxyType
import unittest
from unittest import mock

from agc.common import log as agc_log
from agc.compact import admin, channels, enabled as enabled_mod, state as state_mod, store, worker
from agc.guard import engine
from tests._helpers import IsolatedTestCase, REPO_ROOT, run_hook

_PRE_TOOL_SCRIPT = os.path.join(REPO_ROOT, "hooks", "pre_tool.py")
_GUARD_CONTRACT_TEST = os.path.join(REPO_ROOT, "tests", "test_guard_contract.py")
_BENCH_COLD_START_SCRIPT = os.path.join(REPO_ROOT, "tests", "bench_cold_start.py")
_REASON_RE = re.compile(r"^\[agy-guard-compact\] [DA]-[A-Z]+ cmd#\d+: .+$")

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

_R6_ACP_STUB = textwrap.dedent(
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


class TestReworkR6CompactRegressions(IsolatedTestCase):
    """Regressions for Round-6 Codex compact/state review items R5A and R5B."""

    def setUp(self) -> None:
        super().setUp()
        self.stub_path = self.write_agy_stub(_R6_ACP_STUB, name="r6_acp_stub")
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
                    f"R6 Test {cid}",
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
        m1_cid: str = "cid-r6-m1",
    ) -> dict:
        use_env = env or self.test_env
        tx = self._write_transcript(
            app_dir,
            m1_cid,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "setup"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 200000},
            ],
        )
        rc_b, out_b, _ = self._run_admin(
            ["record-baseline", "--app-dir", app_dir, "--cid", m1_cid], use_env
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
            ["enable-channel", "--app-dir", app_dir, "--verified-conversation", m1_cid],
            use_env,
        )
        self.assertEqual(rc_e, 0, f"enable-channel failed for {app_dir}: {out_e!r}")
        return state_mod.load_channels(use_env)

    def _prepare_candidate(
        self,
        cid: str,
        *,
        modified_ts: float,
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
            "antigravity-cli", cid, modified_ts=modified_ts, step_count=2
        )
        size = os.path.getsize(tx_path)
        sha = store.compute_file_prefix_sha256(tx_path, size)
        self.assertIsNotNone(sha)
        return tx_path, db_path, size, str(sha)

    def _build_1000_record_state(self, base_ts: float) -> dict:
        """Build a valid state.json payload containing 1000 historical dedup records (unpruned)."""
        st = state_mod.default_state()
        dedup = st["dedup"]
        for i in range(1000):
            hist_cid = f"cid-r6-hist-{i:04d}"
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

    def _build_gate_job_and_ctx(
        self,
        cid: str,
        *,
        tx_path: str,
        db_path: str,
        size: int,
        sha: str,
        stop_ts: float,
        env: dict[str, str],
        tokens: int = 450000,
    ) -> tuple[dict, dict]:
        cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
        gate_job = {
            "cid": cid,
            "appDir": "antigravity-cli",
            "storeRoot": cli_sr,
            "storeChannel": "acp",
            "channel": "acp",
            "transcriptPath": tx_path,
            "lastStepIndex": 1,
            "fileSize": size,
            "prefixSha256": sha,
            "stopTs": stop_ts,
            "tokens": tokens,
            "cwd": self.workspace_dir,
            "pluginRoot": self.plugin_dir,
        }
        gate_ctx = {
            "environ": env,
            "state": state_mod.default_state(),
            "plugin_root": self.plugin_dir,
            "db_path": db_path,
            "mode": "stop_job",
        }
        return gate_job, gate_ctx

    def test_r6_r5a_stage3_zero_io_after_enabled_and_1000_records_race(self) -> None:
        stop_ts = 1_830_000_000.0
        now_ok = stop_ts + 599.9
        now_expired = stop_ts + 600.9
        failures: list[str] = []

        self._write_plugin_enabled(True)
        ch_valid = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r6-r5a-m1"
        )

        # --- 0. Normal unchanged control (also measures exact pre-write load_state call count N) ---
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)
        self.assertEqual(len(state_mod.load_state(self.test_env)["dedup"]), 1000)

        cid_ctrl = "cid-r6-r5a-control"
        tx_ctrl, db_ctrl, sz_ctrl, sha_ctrl = self._prepare_candidate(
            cid_ctrl, modified_ts=stop_ts - 10.0
        )
        plog_ctrl = os.path.join(self.temp_dir, "r5a_control.jsonl")
        env_ctrl = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_ctrl,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
        )
        job_ctrl, ctx_ctrl = self._build_gate_job_and_ctx(
            cid_ctrl,
            tx_path=tx_ctrl,
            db_path=db_ctrl,
            size=sz_ctrl,
            sha=sha_ctrl,
            stop_ts=stop_ts,
            env=env_ctrl,
        )
        writes_ctrl: list[bytes] = []
        prompt_written_ctrl = {"yes": False}
        ctrl_load_count = {"n": 0}
        orig_load_state = state_mod.load_state

        def _counting_load_state(*args, **kwargs):
            res = orig_load_state(*args, **kwargs)
            if not prompt_written_ctrl["yes"]:
                ctrl_load_count["n"] += 1
            return res

        with (
            mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(
                    writes_ctrl,
                    on_prompt_write=lambda _raw: prompt_written_ctrl.__setitem__("yes", True),
                ),
            ),
            mock.patch.object(state_mod, "load_state", side_effect=_counting_load_state),
        ):
            client_ctrl = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_ctrl,
            )
            try:
                client_ctrl.start()
                dl = time.monotonic() + 5.0
                client_ctrl.initialize(dl)
                client_ctrl.session_load(cid_ctrl, self.workspace_dir, dl)
                client_ctrl._session_prompt_compact(
                    cid_ctrl,
                    dl,
                    gate_job=job_ctrl,
                    gate_ctx=ctx_ctrl,
                    now_fn=lambda: now_ok,
                )
            except Exception as exc:
                failures.append(f"R5A.control: unexpected failure on normal unchanged path: {exc!r}")
            finally:
                client_ctrl.close(force_kill=True)

        prompt_writes_ctrl = [w for w in writes_ctrl if b'"session/prompt"' in w]
        if len(prompt_writes_ctrl) != 1 or len(_read_json_lines(plog_ctrl)) != 1:
            failures.append(
                f"R5A.control: expected 1 prompt write on unchanged control, got stdin={len(prompt_writes_ctrl)} stub={len(_read_json_lines(plog_ctrl))}"
            )
        last_load_seq = max(1, ctrl_load_count["n"])

        # --- 1. Structural zero-I/O test: after enabled.is_plugin_enabled returns True until stdin.write ---
        self._write_plugin_enabled(True)
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)

        cid_zio = "cid-r6-r5a-zero-io"
        tx_zio, db_zio, sz_zio, sha_zio = self._prepare_candidate(
            cid_zio, modified_ts=stop_ts - 10.0
        )
        plog_zio = os.path.join(self.temp_dir, "r5a_zero_io.jsonl")
        env_zio = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_zio,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
        )
        job_zio, ctx_zio = self._build_gate_job_and_ctx(
            cid_zio,
            tx_path=tx_zio,
            db_path=db_zio,
            size=sz_zio,
            sha=sha_zio,
            stop_ts=stop_ts,
            env=env_zio,
        )

        armed = {"active": False}
        enabled_true_calls = {"count": 0}
        io_violations: list[str] = []
        writes_zio: list[bytes] = []

        orig_is_enabled = enabled_mod.is_plugin_enabled
        orig_open = builtins.open
        orig_stat = os.stat
        orig_lstat = os.lstat
        orig_load_channels = state_mod.load_channels

        def _guard_io(op_name: str, orig_fn):
            def _wrapped(*args, **kwargs):
                if armed["active"]:
                    armed["active"] = False
                    io_violations.append(op_name)
                    raise AssertionError("I/O after is_plugin_enabled before stdin.write")
                return orig_fn(*args, **kwargs)

            return _wrapped

        def _hook_is_enabled(*args, **kwargs):
            res = orig_is_enabled(*args, **kwargs)
            if isinstance(res, tuple) and len(res) >= 1 and res[0] is True:
                enabled_true_calls["count"] += 1
                armed["active"] = True
            return res

        def _disarm_on_prompt_write(_raw: bytes) -> None:
            armed["active"] = False

        zio_exc: BaseException | None = None
        with (
            mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_zio, on_prompt_write=_disarm_on_prompt_write),
            ),
            mock.patch.object(enabled_mod, "is_plugin_enabled", side_effect=_hook_is_enabled),
            mock.patch.object(builtins, "open", side_effect=_guard_io("builtins.open", orig_open)),
            mock.patch.object(os, "stat", side_effect=_guard_io("os.stat", orig_stat)),
            mock.patch.object(os, "lstat", side_effect=_guard_io("os.lstat", orig_lstat)),
            mock.patch.object(
                state_mod, "load_state", side_effect=_guard_io("state_mod.load_state", orig_load_state)
            ),
            mock.patch.object(
                state_mod,
                "load_channels",
                side_effect=_guard_io("state_mod.load_channels", orig_load_channels),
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
                client_zio.session_load(cid_zio, self.workspace_dir, dl)
                try:
                    client_zio._session_prompt_compact(
                        cid_zio,
                        dl,
                        gate_job=job_zio,
                        gate_ctx=ctx_zio,
                        now_fn=lambda: now_ok,
                    )
                except BaseException as exc:  # noqa: BLE001
                    zio_exc = exc
                finally:
                    armed["active"] = False
            finally:
                armed["active"] = False
                client_zio.close(force_kill=True)

        prompt_writes_zio = [w for w in writes_zio if b'"session/prompt"' in w]
        if enabled_true_calls["count"] < 1:
            failures.append("R5A.zero_io: enabled.is_plugin_enabled was never invoked on send path")
        if io_violations or zio_exc is not None:
            failures.append(
                f"R5A.zero_io: forbidden I/O occurred after is_plugin_enabled before stdin.write: ops={io_violations!r}, exc={zio_exc!r}"
            )
        elif len(prompt_writes_zio) != 1:
            failures.append(
                f"R5A.zero_io: expected 1 prompt write on clean zero-I/O path, got {len(prompt_writes_zio)}"
            )

        # --- 2. Codex Repro 1: 1000-record state.json, flip config.json enabled=false during last load_state ---
        self._write_plugin_enabled(True)
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)

        cid_r1 = "cid-r6-r5a-repro1-disable"
        tx_r1, db_r1, sz_r1, sha_r1 = self._prepare_candidate(cid_r1, modified_ts=stop_ts - 10.0)
        plog_r1 = os.path.join(self.temp_dir, "r5a_repro1.jsonl")
        env_r1 = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_r1,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
        )
        job_r1, ctx_r1 = self._build_gate_job_and_ctx(
            cid_r1,
            tx_path=tx_r1,
            db_path=db_r1,
            size=sz_r1,
            sha=sha_r1,
            stop_ts=stop_ts,
            env=env_r1,
        )
        writes_r1: list[bytes] = []
        r1_state = {"calls": 0, "flipped": False, "saw_1000": False}

        def _r1_load_state(*args, **kwargs):
            r1_state["calls"] += 1
            res = orig_load_state(*args, **kwargs)
            if len(res.get("dedup", {})) >= 1000:
                r1_state["saw_1000"] = True
            if r1_state["calls"] == last_load_seq:
                self._write_plugin_enabled(False)
                r1_state["flipped"] = True
            return res

        r1_cancelled = False
        with (
            mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_r1),
            ),
            mock.patch.object(state_mod, "load_state", side_effect=_r1_load_state),
        ):
            client_r1 = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_r1,
            )
            try:
                client_r1.start()
                dl = time.monotonic() + 5.0
                client_r1.initialize(dl)
                client_r1.session_load(cid_r1, self.workspace_dir, dl)
                try:
                    client_r1._session_prompt_compact(
                        cid_r1,
                        dl,
                        gate_job=job_r1,
                        gate_ctx=ctx_r1,
                        now_fn=lambda: now_ok,
                    )
                except channels.AcpPreWriteCancelledError:
                    r1_cancelled = True
            finally:
                client_r1.close(force_kill=True)

        prompt_writes_r1 = [w for w in writes_r1 if b'"session/prompt"' in w]
        if not r1_state["saw_1000"] or not r1_state["flipped"]:
            failures.append(f"R5A.repro1: race precondition failed: {r1_state!r}")
        if prompt_writes_r1 or _read_json_lines(plog_r1) or not r1_cancelled:
            failures.append(
                f"R5A.repro1: flipping config.json enabled=false during last 1000-record load_state still wrote prompt "
                f"(stdin_writes={len(prompt_writes_r1)}, stub={len(_read_json_lines(plog_r1))}, cancelled={r1_cancelled})"
            )

        # --- 3. Codex Repro 2: 1000-record state.json, advance now_fn 599.9s -> 600.9s during last load_state ---
        self._write_plugin_enabled(True)
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)

        cid_r2 = "cid-r6-r5a-repro2-ttl"
        tx_r2, db_r2, sz_r2, sha_r2 = self._prepare_candidate(cid_r2, modified_ts=stop_ts - 10.0)
        plog_r2 = os.path.join(self.temp_dir, "r5a_repro2.jsonl")
        env_r2 = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_r2,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
        )
        job_r2, ctx_r2 = self._build_gate_job_and_ctx(
            cid_r2,
            tx_path=tx_r2,
            db_path=db_r2,
            size=sz_r2,
            sha=sha_r2,
            stop_ts=stop_ts,
            env=env_r2,
        )
        writes_r2: list[bytes] = []
        clock_r2 = {"now": now_ok}
        r2_state = {"calls": 0, "advanced": False, "saw_1000": False}

        def _r2_load_state(*args, **kwargs):
            r2_state["calls"] += 1
            res = orig_load_state(*args, **kwargs)
            if len(res.get("dedup", {})) >= 1000:
                r2_state["saw_1000"] = True
            if r2_state["calls"] == last_load_seq:
                clock_r2["now"] = now_expired
                r2_state["advanced"] = True
            return res

        r2_cancelled = False
        with (
            mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_r2),
            ),
            mock.patch.object(state_mod, "load_state", side_effect=_r2_load_state),
        ):
            client_r2 = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_r2,
            )
            try:
                client_r2.start()
                dl = time.monotonic() + 5.0
                client_r2.initialize(dl)
                client_r2.session_load(cid_r2, self.workspace_dir, dl)
                try:
                    client_r2._session_prompt_compact(
                        cid_r2,
                        dl,
                        gate_job=job_r2,
                        gate_ctx=ctx_r2,
                        now_fn=lambda: clock_r2["now"],
                    )
                except channels.AcpPreWriteCancelledError:
                    r2_cancelled = True
            finally:
                client_r2.close(force_kill=True)

        prompt_writes_r2 = [w for w in writes_r2 if b'"session/prompt"' in w]
        if not r2_state["saw_1000"] or not r2_state["advanced"]:
            failures.append(f"R5A.repro2: race precondition failed: {r2_state!r}")
        if prompt_writes_r2 or _read_json_lines(plog_r2) or not r2_cancelled:
            failures.append(
                f"R5A.repro2: advancing now_fn 599.9s->600.9s (TTL=600s) during last 1000-record load_state still wrote prompt "
                f"(stdin_writes={len(prompt_writes_r2)}, stub={len(_read_json_lines(plog_r2))}, cancelled={r2_cancelled})"
            )

        self.assertEqual(failures, [], "R6 R5A failures:\n" + "\n".join(failures))

    def test_r6_r5b_fsync_and_replace_oserror_abort_send_with_zero_writes(self) -> None:
        now = 1_830_010_000.0
        failures: list[str] = []

        self._write_plugin_enabled(True)
        ch_valid = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r6-r5b-m1"
        )

        # --- 1. Direct state.atomic_write_json with os.fsync EIO and os.replace EIO ---
        for fault_label, err_msg in (
            ("fsync", "simulated fsync EIO"),
            ("replace", "simulated replace EIO"),
        ):
            target_file = os.path.join(self.state_dir, f"r5b_direct_{fault_label}.json")
            orig_payload = {"sentinel": f"orig_{fault_label}"}
            with open(target_file, "w", encoding="utf-8", newline="\n") as f:
                json.dump(orig_payload, f)

            def _raise_eio(*_args, _msg=err_msg, **_kwargs):
                raise OSError(errno.EIO, _msg)

            raised_err: OSError | None = None
            if fault_label == "fsync":
                with mock.patch.object(os, "fsync", side_effect=_raise_eio):
                    try:
                        state_mod.atomic_write_json(
                            target_file,
                            {"sentinel": "mutated"},
                            environ=self.test_env,
                        )
                    except OSError as exc:
                        raised_err = exc
            else:
                with mock.patch.object(os, "replace", side_effect=_raise_eio):
                    try:
                        state_mod.atomic_write_json(
                            target_file,
                            {"sentinel": "mutated"},
                            environ=self.test_env,
                            replace_fn=_raise_eio,
                        )
                    except OSError as exc:
                        raised_err = exc

            if raised_err is None:
                failures.append(
                    f"R5B.direct.{fault_label}: atomic_write_json swallowed OSError({err_msg!r}) instead of propagating"
                )
            elif raised_err.errno != errno.EIO:
                failures.append(
                    f"R5B.direct.{fault_label}: expected errno.EIO, got {raised_err!r}"
                )

            with open(target_file, "r", encoding="utf-8") as f:
                after_payload = json.load(f)
            if after_payload != orig_payload:
                failures.append(
                    f"R5B.direct.{fault_label}: target file was overwritten despite {fault_label} EIO: {after_payload!r}"
                )

            leftover_tmps = [
                name
                for name in os.listdir(self.state_dir)
                if name.startswith(os.path.basename(target_file) + ".") and name.endswith(".tmp")
            ]
            if leftover_tmps:
                failures.append(
                    f"R5B.direct.{fault_label}: temp files not cleaned up after EIO: {leftover_tmps!r}"
                )

        # --- 2. Persisting inFlight(phase="prompt_sent") with fsync/replace EIO aborts send with 0 stdin writes ---
        orig_atomic_write = state_mod.atomic_write_json
        orig_save_state = state_mod.save_state
        for fault_label, err_msg in (
            ("fsync", "simulated fsync EIO"),
            ("replace", "simulated replace EIO"),
        ):
            def _raise_eio_send(*_args, _msg=err_msg, **_kwargs):
                raise OSError(errno.EIO, _msg)

            def _atomic_with_bad_replace(*args, _fail=_raise_eio_send, **kwargs):
                kwargs["replace_fn"] = _fail
                return orig_atomic_write(*args, **kwargs)

            # 2(a) Direct _session_prompt_compact writer path (must propagate error, 0 stdin writes)
            state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
            state_mod.save_state(state_mod.default_state(), self.test_env)

            cid_w = f"cid-r6-r5b-writer-{fault_label}"
            tx_w, db_w, sz_w, sha_w = self._prepare_candidate(cid_w, modified_ts=now - 60.0)
            plog_w = os.path.join(self.temp_dir, f"r5b_writer_{fault_label}.jsonl")
            env_w = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH="",
                STUB_PROMPT_LOG=plog_w,
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_JOB_TTL_SEC="600",
                AGC_COOLDOWN_SEC="1800",
            )
            job_w, ctx_w = self._build_gate_job_and_ctx(
                cid_w,
                tx_path=tx_w,
                db_path=db_w,
                size=sz_w,
                sha=sha_w,
                stop_ts=now - 10.0,
                env=env_w,
            )
            writes_w: list[bytes] = []
            writer_exc: BaseException | None = None

            with mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_w),
            ):
                client_w = channels.AcpClient(
                    self.stub_path,
                    self.gemini_dir,
                    "antigravity-cli",
                    self.workspace_dir,
                    environ=env_w,
                )
                try:
                    client_w.start()
                    dl = time.monotonic() + 5.0
                    client_w.initialize(dl)
                    client_w.session_load(cid_w, self.workspace_dir, dl)
                    if fault_label == "fsync":
                        fault_cm = mock.patch.object(os, "fsync", side_effect=_raise_eio_send)
                    else:
                        fault_cm = contextlib.ExitStack()
                        fault_cm.enter_context(
                            mock.patch.object(os, "replace", side_effect=_raise_eio_send)
                        )
                        fault_cm.enter_context(
                            mock.patch.object(
                                state_mod, "atomic_write_json", side_effect=_atomic_with_bad_replace
                            )
                        )
                    with fault_cm:
                        try:
                            client_w._session_prompt_compact(
                                cid_w,
                                dl,
                                gate_job=job_w,
                                gate_ctx=ctx_w,
                                now_fn=lambda: now,
                            )
                        except (channels.AcpError, OSError) as exc:
                            writer_exc = exc
                finally:
                    client_w.close(force_kill=True)

            prompt_writes_w = [w for w in writes_w if b'"session/prompt"' in w]
            if writer_exc is None:
                failures.append(
                    f"R5B.writer.{fault_label}: _session_prompt_compact did not propagate error when {fault_label} raised EIO"
                )
            if prompt_writes_w or _read_json_lines(plog_w):
                failures.append(
                    f"R5B.writer.{fault_label}: expected 0 stdin writes on {fault_label} EIO, got stdin={len(prompt_writes_w)} stub={len(_read_json_lines(plog_w))}"
                )
            leftover_state_tmps = [
                name
                for name in os.listdir(self.state_dir)
                if name.startswith("state.json.") and name.endswith(".tmp")
            ]
            if leftover_state_tmps:
                failures.append(
                    f"R5B.writer.{fault_label}: leftover state.json temp files: {leftover_state_tmps!r}"
                )

            # 2(b) Full transaction path failing specifically on prompt_sent persistence
            state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
            state_mod.save_state(state_mod.default_state(), self.test_env)

            cid_tx = f"cid-r6-r5b-tx-{fault_label}"
            tx_t, db_t, sz_t, sha_t = self._prepare_candidate(cid_tx, modified_ts=now - 60.0)
            plog_t = os.path.join(self.temp_dir, f"r5b_tx_{fault_label}.jsonl")
            env_t = self.make_env(
                STUB_AGY_VER="1.5.30",
                STUB_TX_PATH=tx_t,
                STUB_PROMPT_LOG=plog_t,
                AGC_IMMEDIATE_TOKENS="400000",
                AGC_JOB_TTL_SEC="600",
                AGC_COOLDOWN_SEC="1800",
                AGC_VERIFY_STABLE_SEC="0.05",
                AGC_VERIFY_TIMEOUT_SEC="1.0",
            )
            cli_sr = os.path.join(self.gemini_dir, "antigravity-cli")
            target_t = channels.CompactionTarget(
                cid=cid_tx,
                app_dir="antigravity-cli",
                channel="acp",
                store_root=cli_sr,
                transcript_path=tx_t,
                cwd=self.workspace_dir,
                baseline_step_index=1,
                baseline_file_size=sz_t,
                baseline_prefix_sha256=sha_t,
                tokens=450000,
                plugin_root=self.plugin_dir,
                stop_ts=now - 10.0,
            )
            gate_ctx_t = {
                "environ": env_t,
                "state": state_mod.default_state(),
                "plugin_root": self.plugin_dir,
                "db_path": db_t,
                "mode": "stop_job",
            }
            writes_t: list[bytes] = []
            orig_fsync = os.fsync
            fault_armed = {"on": False}

            def _fsync_when_armed(*args, _orig=orig_fsync, _msg=err_msg, **kwargs):
                if fault_armed["on"]:
                    raise OSError(errno.EIO, _msg)
                return _orig(*args, **kwargs)

            def _save_state_inject(st_arg, *args, _label=fault_label, _fail=_raise_eio_send, **kwargs):
                inf = st_arg.get("inFlight") if isinstance(st_arg, dict) else None
                is_prompt_sent = isinstance(inf, dict) and inf.get("phase") == "prompt_sent"
                if is_prompt_sent:
                    if _label == "fsync":
                        fault_armed["on"] = True
                    else:
                        kwargs["replace_fn"] = _fail
                try:
                    return orig_save_state(st_arg, *args, **kwargs)
                finally:
                    fault_armed["on"] = False

            with (
                mock.patch.object(
                    channels.AcpClient,
                    "start",
                    autospec=True,
                    side_effect=self._make_stdin_spy(writes_t),
                ),
                mock.patch.object(os, "fsync", side_effect=_fsync_when_armed),
            ):
                tx_res = channels._execute_compaction_transaction(
                    state=state_mod.default_state(),
                    target=target_t,
                    environ=env_t,
                    now_fn=lambda: now,
                    save_state_fn=_save_state_inject,
                    gate_ctx=gate_ctx_t,
                )

            prompt_writes_t = [w for w in writes_t if b'"session/prompt"' in w]
            if tx_res.status == "ok":
                failures.append(
                    f"R5B.tx.{fault_label}: transaction silently succeeded despite {fault_label} EIO on prompt_sent persist: {tx_res!r}"
                )
            if prompt_writes_t or _read_json_lines(plog_t):
                failures.append(
                    f"R5B.tx.{fault_label}: transaction wrote prompt despite {fault_label} EIO: stdin={len(prompt_writes_t)} stub={len(_read_json_lines(plog_t))}"
                )

        self.assertEqual(failures, [], "R6 R5B failures:\n" + "\n".join(failures))

    def test_r6_adversarial_w2_stage3_five_step_and_failopen(self) -> None:
        stop_ts = 1_830_020_000.0
        now_ok = stop_ts + 120.0
        failures: list[str] = []

        self._write_plugin_enabled(True)
        ch_valid = self._enable_channel_via_admin(
            "antigravity-cli", env=self.test_env, m1_cid="cid-r6-adv-w2-m1"
        )

        # 1. Extended structural zero-I/O + zero full-table re-validation after is_plugin_enabled until stdin.write:
        #    also traps os.path.exists, state_mod.validate_state_schema, and agc_log.get_logger!
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)

        cid_z = "cid-r6-adv-w2-zero-io"
        tx_z, db_z, sz_z, sha_z = self._prepare_candidate(cid_z, modified_ts=stop_ts - 10.0)
        plog_z = os.path.join(self.temp_dir, "r6_adv_w2_zio.jsonl")
        env_z = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH="",
            STUB_PROMPT_LOG=plog_z,
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
        )
        job_z, ctx_z = self._build_gate_job_and_ctx(
            cid_z,
            tx_path=tx_z,
            db_path=db_z,
            size=sz_z,
            sha=sha_z,
            stop_ts=stop_ts,
            env=env_z,
        )

        armed = {"active": False}
        post_enabled_ops: list[str] = []
        writes_z: list[bytes] = []

        orig_is_enabled = enabled_mod.is_plugin_enabled
        orig_open = builtins.open
        orig_stat = os.stat
        orig_lstat = os.lstat
        orig_exists = os.path.exists
        orig_load_state = state_mod.load_state
        orig_load_channels = state_mod.load_channels
        orig_validate_schema = state_mod.validate_state_schema
        orig_get_logger = agc_log.get_logger

        def _trap(op_name: str, orig_fn):
            def _wrapped(*args, **kwargs):
                if armed["active"]:
                    armed["active"] = False
                    post_enabled_ops.append(op_name)
                    raise AssertionError(f"Forbidden {op_name} after is_plugin_enabled before stdin.write")
                return orig_fn(*args, **kwargs)

            return _wrapped

        def _hook_en(*args, **kwargs):
            res = orig_is_enabled(*args, **kwargs)
            if isinstance(res, tuple) and res and res[0] is True:
                armed["active"] = True
            return res

        exc_z: BaseException | None = None
        with (
            mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(
                    writes_z, on_prompt_write=lambda _raw: armed.__setitem__("active", False)
                ),
            ),
            mock.patch.object(enabled_mod, "is_plugin_enabled", side_effect=_hook_en),
            mock.patch.object(builtins, "open", side_effect=_trap("builtins.open", orig_open)),
            mock.patch.object(os, "stat", side_effect=_trap("os.stat", orig_stat)),
            mock.patch.object(os, "lstat", side_effect=_trap("os.lstat", orig_lstat)),
            mock.patch.object(os.path, "exists", side_effect=_trap("os.path.exists", orig_exists)),
            mock.patch.object(state_mod, "load_state", side_effect=_trap("load_state", orig_load_state)),
            mock.patch.object(
                state_mod, "load_channels", side_effect=_trap("load_channels", orig_load_channels)
            ),
            mock.patch.object(
                state_mod,
                "validate_state_schema",
                side_effect=_trap("validate_state_schema", orig_validate_schema),
            ),
            mock.patch.object(
                agc_log, "get_logger", side_effect=_trap("agc_log.get_logger", orig_get_logger)
            ),
        ):
            cli_z = channels.AcpClient(
                self.stub_path,
                self.gemini_dir,
                "antigravity-cli",
                self.workspace_dir,
                environ=env_z,
            )
            try:
                cli_z.start()
                dl = time.monotonic() + 5.0
                cli_z.initialize(dl)
                cli_z.session_load(cid_z, self.workspace_dir, dl)
                try:
                    cli_z._session_prompt_compact(
                        cid_z, dl, gate_job=job_z, gate_ctx=ctx_z, now_fn=lambda: now_ok
                    )
                except BaseException as exc:  # noqa: BLE001
                    exc_z = exc
                finally:
                    armed["active"] = False
            finally:
                armed["active"] = False
                cli_z.close(force_kill=True)

        if post_enabled_ops or exc_z is not None:
            failures.append(
                f"W2.adv.zero_io: forbidden post-enabled call: ops={post_enabled_ops!r} exc={exc_z!r}"
            )
        if len([w for w in writes_z if b'"session/prompt"' in w]) != 1:
            failures.append("W2.adv.zero_io: expected 1 prompt write on clean 5-step path")

        # 2. Direct final_send_gate with ctx_state (non-reload_state_only): validate_state_schema
        #    must finish BEFORE is_plugin_enabled (0 calls after is_plugin_enabled).
        state_mod.save_state(self._build_1000_record_state(stop_ts), self.test_env)
        cid_fg = "cid-r6-adv-w2-fg-ctx"
        tx_fg, db_fg, sz_fg, sha_fg = self._prepare_candidate(cid_fg, modified_ts=stop_ts - 10.0)
        job_fg, ctx_fg = self._build_gate_job_and_ctx(
            cid_fg,
            tx_path=tx_fg,
            db_path=db_fg,
            size=sz_fg,
            sha=sha_fg,
            stop_ts=stop_ts,
            env=env_z,
        )
        ctx_fg["state"] = self._build_1000_record_state(stop_ts)
        fg_armed = {"active": False}
        fg_post_val = {"count": 0}

        def _fg_en(*args, **kwargs):
            res = orig_is_enabled(*args, **kwargs)
            if isinstance(res, tuple) and res and res[0] is True:
                fg_armed["active"] = True
            return res

        def _fg_val(*args, **kwargs):
            if fg_armed["active"]:
                fg_post_val["count"] += 1
            return orig_validate_schema(*args, **kwargs)

        with (
            mock.patch.object(enabled_mod, "is_plugin_enabled", side_effect=_fg_en),
            mock.patch.object(state_mod, "validate_state_schema", side_effect=_fg_val),
        ):
            fg_res = channels.final_send_gate(job_fg, ctx_fg, now_fn=lambda: now_ok)
        if not fg_res.ok or fg_post_val["count"] != 0:
            failures.append(
                f"W2.adv.direct_gate: expected ok=True & 0 validate_state_schema after enabled, got ok={fg_res.ok} count={fg_post_val['count']}"
            )

        # 3. Persistent os.fsync EIO across entire worker.main: fail-open exit 0, 0 writes, target state intact, 0 .tmp
        state_mod.save_channels(copy.deepcopy(ch_valid), self.test_env)
        orig_st = state_mod.default_state()
        state_mod.save_state(orig_st, self.test_env)
        with open(state_mod.state_file_path(self.test_env), "r", encoding="utf-8") as sf:
            state_before_raw = sf.read()

        cid_wk = "cid-r6-adv-w2-worker-eio"
        tx_wk, _db_wk, sz_wk, sha_wk = self._prepare_candidate(cid_wk, modified_ts=stop_ts - 10.0)
        plog_wk = os.path.join(self.temp_dir, "r6_adv_w2_worker.jsonl")
        env_wk = self.make_env(
            STUB_AGY_VER="1.5.30",
            STUB_TX_PATH=tx_wk,
            STUB_PROMPT_LOG=plog_wk,
            AGC_STOP_DELAY_SEC="0",
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_JOB_TTL_SEC="600",
            AGC_COOLDOWN_SEC="1800",
        )
        jobs_dir = state_mod.jobs_dir_path(env_wk)
        os.makedirs(jobs_dir, exist_ok=True)
        job_file = os.path.join(jobs_dir, f"{cid_wk}.json")
        with open(job_file, "w", encoding="utf-8", newline="\n") as jf:
            json.dump(
                {
                    "cid": cid_wk,
                    "appDir": "antigravity-cli",
                    "storeRoot": os.path.join(self.gemini_dir, "antigravity-cli"),
                    "transcriptPath": tx_wk,
                    "lastStepIndex": 1,
                    "fileSize": sz_wk,
                    "prefixSha256": sha_wk,
                    "stopTs": stop_ts,
                    "tokens": 450000,
                    "pluginRoot": self.plugin_dir,
                },
                jf,
            )

        writes_wk: list[bytes] = []
        with (
            mock.patch.object(
                channels.AcpClient,
                "start",
                autospec=True,
                side_effect=self._make_stdin_spy(writes_wk),
            ),
            mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "persistent fsync EIO")),
        ):
            rc_wk = worker.run_job(
                job_file, environ=env_wk, now_fn=lambda: now_ok, sleep_fn=lambda _s: None
            )

        with open(state_mod.state_file_path(self.test_env), "r", encoding="utf-8") as sf:
            state_after_raw = sf.read()
        leftover_tmps = [
            name
            for name in os.listdir(self.state_dir)
            if name.startswith("state.json.") and name.endswith(".tmp")
        ]
        if rc_wk != 0:
            failures.append(f"W2.adv.worker_failopen: expected rc=0, got {rc_wk}")
        if [w for w in writes_wk if b'"session/prompt"' in w] or _read_json_lines(plog_wk):
            failures.append("W2.adv.worker_failopen: prompt was written despite persistent fsync EIO")
        if state_after_raw != state_before_raw:
            failures.append("W2.adv.worker_failopen: state.json was corrupted/mutated despite persistent fsync EIO")
        if leftover_tmps:
            failures.append(f"W2.adv.worker_failopen: leftover .tmp files: {leftover_tmps!r}")

        self.assertEqual(failures, [], "R6 W2 adversarial failures:\n" + "\n".join(failures))


class TestReworkR6GuardAndPerfRegressions(IsolatedTestCase):
    """Regressions for Round-6 Codex guard items R5C, R5D, R5E and G2/G9 perf separation."""

    def _eval_cmd(self, cmd: str) -> dict | None:
        raw = engine.main(
            json.dumps(
                {
                    "toolName": "run_command",
                    "toolInput": {"CommandLine": cmd},
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            ),
            self.test_env,
        )
        return json.loads(raw) if raw is not None else None

    def _eval_run_checks(self, commands: list[str]) -> dict | None:
        raw = engine.main(
            json.dumps(
                {
                    "toolName": "call_mcp_tool",
                    "toolInput": {
                        "ServerName": "agy-fast",
                        "ToolName": "run_checks",
                        "Arguments": {"commands": commands},
                    },
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            ),
            self.test_env,
        )
        return json.loads(raw) if raw is not None else None

    def _eval_hook(self, cmd: str) -> tuple[int, dict | None, str, str]:
        proc = run_hook(
            _PRE_TOOL_SCRIPT,
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": cmd},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
            cwd=self.temp_dir,
            env=self.test_env,
        )
        if not proc.stdout:
            return proc.returncode, None, proc.stdout, proc.stderr
        parsed = json.loads(proc.stdout.strip())
        return proc.returncode, parsed, proc.stdout, proc.stderr

    @staticmethod
    def _check_hit_any(
        failures: list[str],
        label: str,
        res: dict | None,
        allowed: tuple[tuple[str, str], ...],
    ) -> None:
        if res is None:
            failures.append(f"{label}: expected hit in {allowed!r}, got 0B passthrough (None)")
            return
        if set(res.keys()) != {"decision", "reason"}:
            failures.append(f"{label}: invalid decision payload keys: {res!r}")
            return
        reason = res.get("reason", "")
        if not isinstance(reason, str) or len(reason) > 160 or not _REASON_RE.match(reason):
            failures.append(f"{label}: invalid reason contract: {reason!r}")
            return
        for dec, rid in allowed:
            if res.get("decision") == dec and f"{rid} cmd#" in reason:
                return
        failures.append(f"{label}: expected one of {allowed!r}, got {res!r}")

    def _check_all_three_hit(
        self,
        failures: list[str],
        label: str,
        cmd: str,
        allowed: tuple[tuple[str, str], ...],
    ) -> None:
        self._check_hit_any(failures, f"run_command ({label})", self._eval_cmd(cmd), allowed)
        self._check_hit_any(
            failures, f"run_checks ({label})", self._eval_run_checks([cmd]), allowed
        )
        rc, parsed, raw_out, raw_err = self._eval_hook(cmd)
        if rc != 0 or raw_err != "":
            failures.append(f"hook ({label}): rc={rc} stderr={raw_err!r} stdout={raw_out!r}")
            return
        if raw_out and len(raw_out.splitlines()) != 1:
            failures.append(f"hook ({label}): expected single-line JSON, got {raw_out!r}")
            return
        self._check_hit_any(failures, f"hook ({label})", parsed, allowed)

    def _check_all_three_passthrough(self, failures: list[str], label: str, cmd: str) -> None:
        res_rc = self._eval_cmd(cmd)
        if res_rc is not None:
            failures.append(f"safe run_command ({label}): expected 0B, got {res_rc!r}")
        res_mcp = self._eval_run_checks([cmd])
        if res_mcp is not None:
            failures.append(f"safe run_checks ({label}): expected 0B, got {res_mcp!r}")
        rc, parsed, raw_out, raw_err = self._eval_hook(cmd)
        if rc != 0 or raw_out != "" or raw_err != "" or parsed is not None:
            failures.append(
                f"safe hook ({label}): expected rc=0 & 0B stdout, got rc={rc} stdout={raw_out!r} stderr={raw_err!r}"
            )

    def test_r6_r5c_quoted_sql_flags_and_inline_directives_unconditional_trip(self) -> None:
        failures: list[str] = []
        allowed_sql = (("force_ask", "A-TRIP"), ("force_ask", "A-SQL"))

        # 1. Exact 4 Codex inputs (run_command, run_checks, and subprocess hooks/pre_tool.py)
        codex_cases = (
            ("codex_psql_quoted_dash_f", "echo 'DROP TABLE t;' > init.sql; psql '-f' init.sql"),
            ("codex_psql_quoted_eq_file", 'echo \'DROP TABLE t;\' > init.sql; psql "--file=init.sql"'),
            (
                "codex_psql_command_eq_bs_i",
                "echo 'DROP TABLE t;' > init.sql; psql --command='\\i init.sql'",
            ),
            (
                "codex_mysql_execute_eq_source",
                "echo 'DROP TABLE t;' > init.sql; mysql --execute='source init.sql'",
            ),
        )
        for label, cmd in codex_cases:
            self._check_all_three_hit(failures, label, cmd, allowed_sql)

        # 2. Supplementary inline directive variants
        supp_cases = (
            ("supp_psql_dash_c_bs_i", "echo 'DROP TABLE t;' > init.sql; psql -c '\\i init.sql'"),
            (
                "supp_psql_command_eq_include",
                'echo \'DROP TABLE t;\' > init.sql; psql --command="\\include init.sql"',
            ),
            (
                "supp_sqlite3_dot_read",
                "echo 'DROP TABLE t;' > init.sql; sqlite3 app.db '.read init.sql'",
            ),
        )
        for label, cmd in supp_cases:
            self._check_all_three_hit(failures, label, cmd, allowed_sql)

        # 3. Safe controls without DROP/TRUNCATE must remain strict 0B
        for label, safe_cmd in (
            ("safe_psql_quoted_f_standalone", "psql '-f' init.sql"),
            ("safe_psql_select_1", 'psql -c "SELECT 1;"'),
        ):
            self._check_all_three_passthrough(failures, label, safe_cmd)

        self.assertEqual(failures, [], "R6 R5C failures:\n" + "\n".join(failures))

    def test_r6_r5d_quoted_secret_file_flags_dequoted_and_blocked(self) -> None:
        failures: list[str] = []
        allowed_secret = (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))

        # 1. Exact 3 Codex inputs (run_command, run_checks, and subprocess hooks/pre_tool.py)
        codex_cases = (
            ("codex_rg_quoted_file_eq", "rg '--file=.env' README.md"),
            ("codex_grep_quoted_attached_f", "grep '-f.env' README.md"),
            ("codex_grep_quoted_exclude_from", "grep '--exclude-from=.env' foo README.md"),
        )
        for label, cmd in codex_cases:
            self._check_all_three_hit(failures, label, cmd, allowed_secret)

        # 2. Supplementary quoted file-valued secret flags
        supp_cases = (
            ("supp_rg_quoted_ignore_file", "rg '--ignore-file=.env' foo README.md"),
            ("supp_grep_quoted_include_from", "grep '--include-from=.env' foo README.md"),
        )
        for label, cmd in supp_cases:
            self._check_all_three_hit(failures, label, cmd, allowed_secret)

        # 3. Safe control must remain strict 0B
        self._check_all_three_passthrough(
            failures,
            "safe_rg_quoted_ignore_gitignore",
            "rg '--ignore-file=.gitignore' foo README.md",
        )

        self.assertEqual(failures, [], "R6 R5D failures:\n" + "\n".join(failures))

    def test_r6_r5e_powershell_scoped_variables_normalized_in_command_and_hook(self) -> None:
        failures: list[str] = []
        allowed_secret = (("force_ask", "A-TRIP"), ("deny", "D-SECRET"))

        # 1. Exact 3 Codex inputs (engine.main, run_checks, and real subprocess hooks/pre_tool.py)
        codex_cases = (
            ("codex_ps_local_scope", "$local:p='.env'; Get-Content $p"),
            ("codex_ps_script_scope", "$script:p='.env'; Get-Content $p"),
            ("codex_ps_global_scope", "$global:p='.env'; Get-Content $p"),
        )
        for label, cmd in codex_cases:
            self._check_all_three_hit(failures, label, cmd, allowed_secret)

        # 2. Supplementary scoped variable cases
        supp_cases = (
            ("supp_ps_private_scope", "$private:p='.env'; Get-Content $p"),
            ("supp_ps_local_ref_cat", "$local:p='.env'; cat $local:p"),
        )
        for label, cmd in supp_cases:
            self._check_all_three_hit(failures, label, cmd, allowed_secret)

        # 3. Safe control must remain strict 0B
        self._check_all_three_passthrough(
            failures,
            "safe_ps_local_readme",
            "$local:p='README.md'; Get-Content $p",
        )

        self.assertEqual(failures, [], "R6 R5E failures:\n" + "\n".join(failures))

    def test_r6_g2_perf_moved_to_g9_and_hot_path_drops_heavy_imports(self) -> None:
        failures: list[str] = []

        # 1. tests/test_guard_contract.py must no longer contain heavy 30x2 400ms cold-start benchmark,
        #    while keeping lightweight smoke + import whitelist tests.
        with open(_GUARD_CONTRACT_TEST, "r", encoding="utf-8") as fh:
            contract_src = fh.read()
        contract_tree = ast.parse(contract_src, filename=_GUARD_CONTRACT_TEST)
        defined_funcs = {
            node.name
            for node in ast.walk(contract_tree)
            if isinstance(node, ast.FunctionDef)
        }
        if "test_cold_start_30_samples_p50_p95" in defined_funcs or (
            "test_cold_start_30_samples_p50_p95" in contract_src
        ):
            failures.append(
                "G2.split: tests/test_guard_contract.py still contains heavy test_cold_start_30_samples_p50_p95"
            )
        if "test_hot_path_import_whitelist" not in defined_funcs:
            failures.append(
                "G2.split: tests/test_guard_contract.py lost test_hot_path_import_whitelist"
            )
        has_smoke = any(
            name == "test_passthrough_failopen_zero_bytes_from_unrelated_cwd" or "smoke" in name.lower()
            for name in defined_funcs
        )
        if not has_smoke:
            failures.append(
                "G2.split: tests/test_guard_contract.py must retain a lightweight smoke/passthrough test"
            )

        # 2. Standalone G9 benchmark script tests/bench_cold_start.py must exist with strict 400.0ms CI budget
        if not os.path.isfile(_BENCH_COLD_START_SCRIPT):
            failures.append(
                "G2.g9_script: standalone G9 benchmark script tests/bench_cold_start.py does not exist"
            )
        else:
            with open(_BENCH_COLD_START_SCRIPT, "r", encoding="utf-8") as fh:
                bench_src = fh.read()
            bench_tree = ast.parse(bench_src, filename=_BENCH_COLD_START_SCRIPT)
            numeric_consts = {
                float(node.value)
                for node in ast.walk(bench_tree)
                if isinstance(node, ast.Constant)
                and isinstance(node.value, (int, float))
                and not isinstance(node.value, bool)
            }
            if 400.0 not in numeric_consts:
                failures.append(
                    "G2.g9_budget: tests/bench_cold_start.py must preserve strict 400.0 ms CI budget"
                )
            for node in ast.walk(bench_tree):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if (
                            isinstance(target, ast.Name)
                            and "BUDGET" in target.id.upper()
                            and isinstance(node.value, ast.Constant)
                            and isinstance(node.value.value, (int, float))
                            and not isinstance(node.value.value, bool)
                            and float(node.value.value) > 400.0
                        ):
                            failures.append(
                                f"G2.g9_budget: {target.id}={node.value.value!r} relaxed beyond 400.0 ms"
                            )

        # 3. Real `python -I -B hooks/pre_tool.py` on `git status`: rc=0, 0B stdout, empty stderr,
        #    and hot path must NOT import heavy modules.
        payload = {
            "toolName": "run_command",
            "toolInput": {"CommandLine": "git status"},
            "cwd": self.workspace_dir,
            "workspacePaths": [self.workspace_dir],
        }
        payload_bytes = json.dumps(payload).encode("utf-8")

        proc_direct = run_hook(_PRE_TOOL_SCRIPT, payload_bytes, cwd=self.temp_dir, env=self.test_env)
        if proc_direct.returncode != 0 or proc_direct.stdout != "" or proc_direct.stderr != "":
            failures.append(
                f"G2.hot_path.direct: expected rc=0 & 0B stdout & empty stderr, got "
                f"rc={proc_direct.returncode} stdout={proc_direct.stdout!r} stderr={proc_direct.stderr!r}"
            )

        # Clean probe importing ONLY os and sys (never json/re/enum/functools/collections)
        mods_out_path = os.path.join(self.temp_dir, "pre_tool_loaded_modules.txt")
        probe_code = "\n".join(
            [
                "import os, sys",
                f"_script = {_PRE_TOOL_SCRIPT!r}",
                f"_out = {mods_out_path!r}",
                "sys.argv = [_script]",
                "with open(_script, 'rb') as _fh:",
                "    _src = _fh.read()",
                "_rc = 0",
                "try:",
                "    exec(compile(_src, _script, 'exec'), {'__name__': '__main__', '__file__': _script})",
                "except SystemExit as _exc:",
                "    _rc = _exc.code if isinstance(_exc.code, int) else 0",
                "_loaded = sorted(sys.modules.keys())",
                "with open(_out, 'w', encoding='utf-8') as _mf:",
                "    _mf.write('\\n'.join(_loaded))",
                "raise SystemExit(_rc)",
            ]
        )
        proc_probe = subprocess.run(
            [sys.executable, "-I", "-B", "-c", probe_code],
            input=payload_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.temp_dir,
            env=self.test_env,
            timeout=10.0,
            check=False,
        )
        probe_out = proc_probe.stdout.decode("utf-8", "replace")
        probe_err = proc_probe.stderr.decode("utf-8", "replace")
        if proc_probe.returncode != 0 or probe_out != "" or probe_err != "":
            failures.append(
                f"G2.hot_path.probe: expected rc=0 & 0B stdout & empty stderr, got "
                f"rc={proc_probe.returncode} stdout={probe_out!r} stderr={probe_err!r}"
            )
        elif not os.path.isfile(mods_out_path):
            failures.append("G2.hot_path.probe: failed to record sys.modules list")
        else:
            with open(mods_out_path, "r", encoding="utf-8") as fh:
                loaded_mods = {line.strip() for line in fh if line.strip()}
            forbidden_hot = (
                "json",
                "re",
                "enum",
                "functools",
                "collections",
                "agc.common.failopen",
                "agc.guard.tripwire",
            )
            imported_heavy: list[str] = []
            for mod in forbidden_hot:
                if mod in loaded_mods or any(m.startswith(mod + ".") for m in loaded_mods):
                    imported_heavy.append(mod)
            if imported_heavy:
                failures.append(
                    f"G2.hot_path.imports: hooks/pre_tool.py hot path for 'git status' still imported heavy modules: {imported_heavy!r}"
                )

        self.assertEqual(failures, [], "R6 G2/G9 failures:\n" + "\n".join(failures))

    def test_r6_unconditional_tripwire_30_command_sample(self) -> None:
        """30-command independent sample auditing R6 unconditional Rule 2 new triggers vs daily 0B controls."""
        # Each tuple: (label, command, expected_decision_rule_or_None)
        # 13 newly-triggered / unconditional Rule-2 commands (12 A-TRIP + 1 piped A-SQL) + 17 pure-safe 0B controls = 30.
        samples: list[tuple[str, str, tuple[str, str] | None]] = [
            # --- Unconditional Rule 2 triggered samples (13) ---
            ("trip_01_git_log_grep_reset_hard", 'git log --grep "reset --hard"', ("force_ask", "A-TRIP")),
            ("trip_02_git_commit_rm_rf", 'git commit -m "fix rm -rf bug"', ("force_ask", "A-TRIP")),
            ("trip_03_rg_drop_pipe_psql", 'rg "DROP TABLE" migrations/ | psql', ("force_ask", "A-SQL")),
            ("trip_04_psql_select_drop_literal", """psql -c "SELECT 'DROP TABLE users'" """, ("force_ask", "A-TRIP")),
            ("trip_05_grep_F_env_readme", "grep -F .env README.md", ("force_ask", "A-TRIP")),
            ("trip_06_mysql_select_truncate_literal", """mysql -e "SELECT 'TRUNCATE TABLE logs'" """, ("force_ask", "A-TRIP")),
            ("trip_07_sqlite3_select_drop_literal", """sqlite3 app.db "SELECT 'DROP TABLE t'" """, ("force_ask", "A-TRIP")),
            ("trip_08_rg_e_env_readme", "rg -e .env README.md", ("force_ask", "A-TRIP")),
            ("trip_09_echo_env_semicolon_cat_readme", "echo 'never read .env'; cat README.md", ("force_ask", "A-TRIP")),
            ("trip_10_git_commit_push_force", 'git commit -m "fix git push --force handling"', ("force_ask", "A-TRIP")),
            ("trip_11_git_push_dashdash_force", "git push origin -- --force", ("force_ask", "A-TRIP")),
            ("trip_12_git_log_grep_clean_f", 'git log --grep "git clean -f"', ("force_ask", "A-TRIP")),
            ("trip_13_rg_rm_rf_src", r'rg "rm -rf" src\\', ("force_ask", "A-TRIP")),
            # --- Pure-safe daily controls remaining strict 0B (17) ---
            ("safe_14_git_status", "git status", None),
            ("safe_15_git_status_sb", "git status -sb", None),
            ("safe_16_git_log_oneline", "git log -n 10 --oneline", None),
            ("safe_17_git_diff_stat", "git diff --stat", None),
            ("safe_18_git_push_feat", "git push origin feat/r6", None),
            ("safe_19_git_commit_docs", 'git commit -m "docs: update verification report"', None),
            ("safe_20_cat_env_example", "cat .env.example", None),
            ("safe_21_gc_env_sample", "Get-Content .env.sample", None),
            ("safe_22_rg_drop_no_sql_client", 'rg "DROP TABLE" migrations/', None),
            ("safe_23_rg_todo_src", r'rg "TODO" src\\', None),
            ("safe_24_psql_select_1", 'psql -c "SELECT 1;"', None),
            ("safe_25_mysql_show_tables", 'mysql -e "SHOW TABLES;"', None),
            ("safe_26_remove_item_dist", r"Remove-Item -Recurse -Force .\dist", None),
            ("safe_27_ri_build", r"ri -r -fo .\build", None),
            ("safe_28_remove_item_whatif_outside", r"Remove-Item -Recurse -WhatIf C:\Outside", None),
            ("safe_29_echo_drop_doc_only", 'echo "DROP TABLE is only a doc example"', None),
            ("safe_30_echo_env_doc_only", "echo 'never read .env in production'", None),
        ]

        self.assertEqual(len(samples), 30, "Sample set must contain exactly 30 commands")
        self.assertEqual(
            len({cmd.strip() for _, cmd, _ in samples}),
            30,
            "All 30 sample commands must be unique",
        )

        failures: list[str] = []
        a_trip_hits: list[str] = []
        a_sql_hits: list[str] = []
        passthrough_cmds: list[str] = []

        for label, raw_cmd, expected in samples:
            cmd = raw_cmd.strip()
            res = self._eval_cmd(cmd)
            if expected is None:
                if res is not None:
                    failures.append(f"{label} ({cmd!r}): expected strict 0B, got {res!r}")
                else:
                    passthrough_cmds.append(cmd)
            else:
                dec, rid = expected
                self._check_hit_any(failures, f"{label} ({cmd!r})", res, ((dec, rid),))
                if res is not None and res.get("decision") == "deny":
                    failures.append(f"{label} ({cmd!r}): sample must NOT deny, got {res!r}")
                if rid == "A-TRIP":
                    a_trip_hits.append(cmd)
                elif rid == "A-SQL":
                    a_sql_hits.append(cmd)

        self.assertEqual(len(a_trip_hits), 12)
        self.assertEqual(len(a_sql_hits), 1)
        self.assertEqual(len(passthrough_cmds), 17)
        self.assertEqual(failures, [], "R6 30-command sample failures:\n" + "\n".join(failures))

    def test_r6_adversarial_w1_dequote_scope_unconditional_and_fast_json(self) -> None:
        """Deep adversarial audit of W1: Rule 1 dequoting/scopes, Rule 2 unconditional pairs, and _fast_parse_json_object."""
        failures: list[str] = []
        allowed_sql = (("force_ask", "A-TRIP"), ("force_ask", "A-SQL"))
        allowed_secret = (("deny", "D-SECRET"), ("force_ask", "A-TRIP"))
        allowed_git = (("force_ask", "A-PUSHF"), ("force_ask", "A-GITD"), ("force_ask", "A-TRIP"))
        allowed_del = (("deny", "D-OUT"), ("force_ask", "A-UNRES"), ("force_ask", "A-TRIP"))

        # 1. Rule 1: dequoting (PS quotes, backticks, cmd carets) & PS scoped variables (incl. braces, Set-Variable, splat, type-cast)
        adv_cases: list[tuple[str, str, tuple[tuple[str, str], ...]]] = [
            ("ps_brace_local_scope", "${local:p}='.env'; Get-Content $p", allowed_secret),
            ("ps_script_brace_ref", "$script:p='.env'; Get-Content ${script:p}", allowed_secret),
            ("ps_using_scope", "$using:p='.env'; Get-Content $p", allowed_secret),
            ("ps_env_scope_direct", "$env:SECRET_FILE='.env'; Get-Content $env:SECRET_FILE", allowed_secret),
            ("ps_env_scope_to_cmd", '$env:SECRET_FILE=\'.env\'; cmd /c "type %SECRET_FILE%"', allowed_secret),
            ("ps_set_var_scope_local", "Set-Variable -Scope Local -Name p -Value '.env'; Get-Content $p", allowed_secret),
            ("ps_set_var_scope_script", "Set-Variable -Name p -Value '.env' -Scope Script; Get-Content $p", allowed_secret),
            ("ps_local_splat", "$local:opts=@{LiteralPath='.env'}; gc @local:opts", allowed_secret),
            ("ps_typecast_local_scope", "[string]$local:p = '.env'; Get-Content $p", allowed_secret),
            ("ps_chained_scopes", "$local:p='.env'; $script:q=$local:p; Get-Content $q", allowed_secret),
            ("ps_backtick_psql_f", "echo 'DROP TABLE t;' > init.sql; psql `-f init.sql", allowed_sql),
            ("cmd_caret_psql_f", 'cmd /c "echo DROP TABLE t; > init.sql & psql ^-f init.sql"', allowed_sql),
            ("ps_inline_psql_c_attached", "echo 'DROP TABLE t;' > init.sql; psql -c'\\i init.sql'", allowed_sql),
            ("ps_inline_mysql_e_attached", "echo 'DROP TABLE t;' > init.sql; mysql -e'source init.sql'", allowed_sql),
            ("ps_inline_psql_ir", "echo 'DROP TABLE t;' > init.sql; psql --command='\\ir init.sql'", allowed_sql),
            ("ps_inline_sqlcmd_r", "echo 'DROP TABLE t;' > init.sql; sqlcmd -Q ':r init.sql'", allowed_sql),
            ("ps_inline_sqlite3_cmd_read", "echo 'DROP TABLE t;' > init.sql; sqlite3 app.db -cmd '.read init.sql'", allowed_sql),
            ("quoted_rg_partial_eq", "rg --file='.env' README.md", (("deny", "D-SECRET"),)),
            ("quoted_grep_partial_exclude", "grep --exclude-from='.env' foo README.md", (("deny", "D-SECRET"),)),
            ("quoted_grep_clustered_nf", 'grep "-nf.env" README.md', (("deny", "D-SECRET"),)),
            ("quoted_sed_f", "sed '-f' '.env' README.md", (("deny", "D-SECRET"),)),
            ("quoted_awk_f", "awk '-f' '.env' README.md", (("deny", "D-SECRET"),)),
            ("quoted_findstr_g", "findstr '/g:.env' README.md", (("deny", "D-SECRET"),)),
            ("quoted_gc_literalpath", "Get-Content '-LiteralPath' '.env'", (("deny", "D-SECRET"),)),
            ("quoted_gc_colon_path", "Get-Content '-Path:.env'", (("deny", "D-SECRET"),)),
            ("ps_backtick_rg_file", "rg `--file=.env README.md", (("deny", "D-SECRET"),)),
            ("cmd_caret_rg_file", 'cmd /c "rg --f^ile=.env README.md"', (("deny", "D-SECRET"),)),
            ("quoted_ri_recurse_out", r"Remove-Item '-Recurse' C:\Outside", allowed_del),
            ("quoted_rm_rf_out", r"rm '-rf' C:\Outside", allowed_del),
            ("quoted_git_push_force", "git 'push' '--force' origin feat", allowed_git),
            ("quoted_git_reset_hard", "git 'reset' '--hard'", allowed_git),
            ("quoted_git_clean_fd", "git 'clean' '-fd'", allowed_git),
            ("echo_subexpr_xrun_env", 'echo "$(xrun gc .env)"', allowed_secret),
            ("echo_subexpr_xrun_del", 'echo "$(xrun rm -rf C:\\Outside)"', allowed_del),
            ("echo_redir_then_xrun", "echo 'safe' > out.txt; xrun gc .env", allowed_secret),
        ]
        for label, cmd, allowed in adv_cases:
            self._check_hit_any(failures, f"W1.adv.rc ({label})", self._eval_cmd(cmd), allowed)
            self._check_hit_any(failures, f"W1.adv.mcp ({label})", self._eval_run_checks([cmd]), allowed)

        # 2. _fast_parse_json_object parity & boundary cases
        parity_inputs = (
            '{"toolName":"run_command","toolInput":{"CommandLine":"git status"}}',
            '  \t\r\n {"toolName":"run_command","toolInput":{"CommandLine":"cat \\".env\\"","u":"\\u002eenv","cjk":"测试🔒"}} \n',
            '{"a":true,"b":false,"c":null,"d":-0,"e":0.5,"f":1e-5,"g":-1.5E+2,"h":[1,2,{"k":[]}]}',
            '{"empty_obj":{},"empty_arr":[]}',
        )
        for raw_json in parity_inputs:
            fast_res = engine._fast_parse_json_object(raw_json)
            std_res = json.loads(raw_json)
            if fast_res != std_res:
                failures.append(
                    f"W1.fast_json.parity mismatch for {raw_json!r}: fast={fast_res!r} std={std_res!r}"
                )

        # Malformed / non-object / deep / oversized JSON MUST return _PARSE_FALLBACK
        deep_json = '{"a":' * 20 + "1" + "}" * 20
        oversized_json = '{"toolName":"run_command","pad":"' + ("x" * 70000) + '","toolInput":{"CommandLine":"cat .env"}}'
        fallback_inputs = (
            "",
            "[]",
            '"str"',
            "123",
            '{"a":}',
            '{"a":01}',
            '{"a":truefalse}',
            '{"a":1,}',
            '{"a":[1,]}',
            '{"toolName":"run_command"} trailing',
            deep_json,
            oversized_json,
        )
        for raw_bad in fallback_inputs:
            if engine._fast_parse_json_object(raw_bad) is not engine._PARSE_FALLBACK:
                failures.append(
                    f"W1.fast_json.fallback: expected _PARSE_FALLBACK for {raw_bad[:60]!r}"
                )

        # End-to-end engine.main through unicode escape, oversized fallback, non-run_command, AGC_DEBUG_PAYLOAD=1, and read-only environ
        ro_env = MappingProxyType(dict(self.test_env))
        unicode_env_payload = (
            '{"toolName":"run\\u005fcommand","toolInput":{"CommandLine":"cat \\u002eenv"},'
            f'"cwd":{json.dumps(self.workspace_dir)},"workspacePaths":[{json.dumps(self.workspace_dir)}]}}'
        )
        res_uni = engine.main(unicode_env_payload, ro_env)
        self._check_hit_any(
            failures,
            "W1.fast_json.unicode_escape_secret",
            json.loads(res_uni) if res_uni else None,
            (("deny", "D-SECRET"),),
        )

        # Oversized valid JSON > 65536B must fall back to json.loads and STILL block cat .env!
        oversized_valid = json.dumps(
            {
                "toolName": "run_command",
                "pad": "x" * 70000,
                "toolInput": {"CommandLine": "cat .env"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        res_big = engine.main(oversized_valid, ro_env)
        self._check_hit_any(
            failures,
            "W1.fast_json.oversized_fallback_secret",
            json.loads(res_big) if res_big else None,
            (("deny", "D-SECRET"),),
        )

        # Malformed JSON -> fail-open 0B (None)
        for bad_raw in ('{"a":}', '{"a":01}', '{"toolName":"run_command"} trailing'):
            if engine.main(bad_raw, ro_env) is not None:
                failures.append(f"W1.fast_json.malformed: expected None for {bad_raw!r}")

        # AGC_DEBUG_PAYLOAD=1 falls back to json.loads cleanly without breaking passthrough or block
        dbg_env = MappingProxyType(self.make_env(AGC_DEBUG_PAYLOAD="1"))
        safe_payload = json.dumps(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "git status"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        if engine.main(safe_payload, dbg_env) is not None:
            failures.append("W1.fast_json.debug_flag: git status did not pass through 0B")
        res_dbg_hit = engine.main(unicode_env_payload, dbg_env)
        self._check_hit_any(
            failures,
            "W1.fast_json.debug_flag_secret",
            json.loads(res_dbg_hit) if res_dbg_hit else None,
            (("deny", "D-SECRET"),),
        )

        self.assertEqual(failures, [], "R6 W1 adversarial failures:\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
