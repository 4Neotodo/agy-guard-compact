"""Gated ACP compaction channel, post-verification observer, and at-most-once transaction."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
import math
import ntpath
import os
import queue
import re
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Iterable

from agc.common import env as agc_env
from agc.common import log as agc_log
from agc.common import winpath
from agc.compact import discover, enabled, lock as lock_mod, state as state_mod, store, uri

CREATE_NO_WINDOW = 0x08000000
MIN_SQLITE_IDLE_SEC = 2.0
DEFAULT_EXPECTED_DELTA_TYPES: tuple[str, ...] = ("USER_INPUT", "CHECKPOINT")
FORBIDDEN_DELTA_TYPES = frozenset(
    {
        "PLANNER_RESPONSE",
        "TOOL_CALL",
        "TOOL_RESULT",
        "RUN_COMMAND",
        "MCP_TOOL",
        "CALL_MCP_TOOL",
    }
)
MAX_CONSECUTIVE_PRE_PROMPT_ERRORS = 3

_SAFE_ACP_METHODS = frozenset({"initialize", "session/load", "session/prompt"})
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_]{1,48}$")
_SAFE_REASON_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:pre_prompt:|prompt_sent:)?acp_rpc_error:(?:initialize|session/load|session/prompt|unknown):code=(?:-?\d+|unknown)$"),
    re.compile(r"^(?:pre_prompt:|prompt_sent:)?acp_timeout:(?:initialize|session/load|session/prompt|stdin_write|unknown)$"),
    re.compile(r"^(?:pre_prompt:|prompt_sent:)?acp_eof:(?:initialize|session/load|session/prompt|unknown)$"),
    re.compile(r"^(?:pre_prompt:|prompt_sent:)?acp_(?:spawn_failed|stdin_unavailable|stdin_write_failed)$"),
    re.compile(r"^(?:pre_prompt:|prompt_sent:)?(?:in_flight_persist_failed|prompt_sent_persist_failed)$"),
    re.compile(r"^(?:pre_prompt:|prompt_sent:)?verify_failed:[A-Za-z0-9_.:-]{1,96}$"),
    re.compile(r"^stale_in_flight(?:_pre_prompt|:(?:pre_prompt|prompt_sent|unknown))$"),
    re.compile(r"^stale_in_flight_prompt_sent$"),
    re.compile(r"^(?:consecutive_pre_prompt_errors|channel_disabled|channel_health_corrupt|unresolved|incident)$"),
    re.compile(r"^unresolved:(?:pre_prompt:|prompt_sent:)?(?:acp_rpc_error:(?:initialize|session/load|session/prompt|unknown):code=(?:-?\d+|unknown)|acp_timeout:(?:initialize|session/load|session/prompt|stdin_write|unknown)|acp_eof:(?:initialize|session/load|session/prompt|unknown)|acp_(?:spawn_failed|stdin_unavailable|stdin_write_failed)|verify_failed:[A-Za-z0-9_.:-]{1,96}|stale_in_flight:(?:pre_prompt|prompt_sent|unknown))$"),
)


def _safe_method_name(method: str) -> str:
    return method if method in _SAFE_ACP_METHODS else "unknown"


def _safe_token_ident(raw: Any) -> str:
    if isinstance(raw, str):
        s = raw.strip()
        if _SAFE_IDENT_RE.match(s):
            return s
    return "unknown"


def sanitize_error_reason(reason: Any) -> str:
    """Restrict persisted/displayed ACP error strings strictly to safe category, phase, and numeric code."""
    if not isinstance(reason, str):
        return "acp_error"
    s = reason.strip()
    if not s:
        return ""
    for pat in _SAFE_REASON_PATTERNS:
        if pat.match(s):
            return s
    return "acp_error"


class AcpError(RuntimeError):
    """Base error for ACP transport/protocol failures."""


class AcpTransportError(AcpError):
    """Subprocess spawn/EOF/broken-pipe error."""


class AcpTimeoutError(AcpError):
    """Monotonic deadline expired during ACP exchange."""

    def __init__(self, message: str, *, write_started: bool = False) -> None:
        super().__init__(message)
        self.write_started = write_started


class AcpRpcError(AcpError):
    """ACP server returned a JSON-RPC error object."""


class AcpPreWriteCancelledError(AcpError):
    """Raised when final_send_gate aborts strictly before any byte is written to stdin."""

    def __init__(self, gate_result: "GateResult") -> None:
        super().__init__(gate_result.reason)
        self.gate_result = gate_result


class _AcpPromptSentPersistError(AcpError):
    """Raised when persisting inFlight.phase='prompt_sent' fails strictly before stdin.write."""


_ACTIVE_TOKENS_LOCK = threading.Lock()
_ACTIVE_PRE_PROMPT_TOKENS: dict[object, tuple[str, str, int, float]] = {}
_ACTIVE_PROMPT_SENT_TOKENS: dict[object, tuple[str, str, int, float]] = {}


def _in_flight_matches_token(
    in_flight: Any,
    token: object | None,
    expected_phase: str,
    registry: dict[object, tuple[str, str, int, float]],
) -> bool:
    if token is None or not isinstance(in_flight, dict):
        return False
    if in_flight.get("phase") != expected_phase:
        return False
    with _ACTIVE_TOKENS_LOCK:
        expected = registry.get(token)
    if expected is None:
        return False
    raw_started = in_flight.get("startedAt")
    if not isinstance(raw_started, (int, float)) or isinstance(raw_started, bool):
        return False
    started_f = float(raw_started)
    if not math.isfinite(started_f) or started_f <= 0.0:
        return False
    return (
        in_flight.get("appDir") == expected[0]
        and in_flight.get("cid") == expected[1]
        and in_flight.get("baselineLastStepIndex") == expected[2]
        and abs(started_f - expected[3]) <= 1e-6
    )


def _parse_positive_timestamp(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) and f > 0.0 else None
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        parsed = store.parse_timestamp(s)
        if parsed is not None and math.isfinite(parsed) and parsed > 0.0:
            return float(parsed)
    return None


def _extract_effective_reset_at(
    state: dict[str, Any] | None,
    channels_data: dict[str, Any] | None,
    entry: dict[str, Any] | None = None,
) -> tuple[bool, float | None]:
    """Return (valid, max_reset_at) across state.json, channels.json, and channel entry."""
    sources: list[Any] = []
    if isinstance(state, dict) and "resetAt" in state:
        sources.append(state.get("resetAt"))
    if isinstance(channels_data, dict) and "resetAt" in channels_data:
        sources.append(channels_data.get("resetAt"))
    if isinstance(entry, dict) and "resetAt" in entry:
        sources.append(entry.get("resetAt"))

    max_ts: float | None = None
    for raw in sources:
        if raw is None:
            continue
        parsed = _parse_positive_timestamp(raw)
        if parsed is None:
            return False, None
        max_ts = parsed if max_ts is None else max(max_ts, parsed)
    return True, max_ts


def _check_channel_entry_against_reset_at(
    entry: dict[str, Any],
    effective_reset_at: float | None,
) -> tuple[bool, str]:
    """Validate channel verification & baseline timestamps against any persisted resetAt."""
    base_rec_raw = entry.get("baselineRecordedAt")
    base_rec_ts: float | None = None
    if "baselineRecordedAt" in entry and base_rec_raw is not None:
        base_rec_ts = _parse_positive_timestamp(base_rec_raw)
        if base_rec_ts is None:
            return False, "invalid_baseline_recorded_at"

    if effective_reset_at is None:
        return True, "ok"

    ver_ts = _parse_positive_timestamp(entry.get("verifiedAt"))
    if ver_ts is None or ver_ts <= effective_reset_at:
        return False, "channel_predates_reset"
    if base_rec_ts is None or base_rec_ts <= effective_reset_at:
        return False, "baseline_predates_reset"
    return True, "ok"


def _targets_strictly_match(target: "CompactionTarget", job: dict[str, Any]) -> tuple[bool, str]:
    """Enforce exact 8-field identity & presence symmetry between CompactionTarget and gate_job."""
    if not isinstance(target, CompactionTarget) or not isinstance(job, dict):
        return False, "target_binding_mismatch"

    # 1. cid
    j_cid = job.get("cid")
    if not isinstance(j_cid, str) or not j_cid or j_cid != target.cid:
        return False, "target_binding_mismatch"

    # 2. appDir
    j_app = job.get("appDir")
    if not isinstance(j_app, str) or not j_app or j_app != target.app_dir:
        return False, "target_binding_mismatch"

    # 3. channel
    j_ch = job.get("channel")
    j_sc = job.get("storeChannel")
    if j_ch is not None and j_sc is not None and j_ch != j_sc:
        return False, "target_binding_mismatch"
    eff_ch = j_ch if j_ch is not None else j_sc
    if not isinstance(eff_ch, str) or not eff_ch or eff_ch != target.channel:
        return False, "target_binding_mismatch"

    # 4. transcriptPath
    j_tx = job.get("transcriptPath")
    if (
        not isinstance(j_tx, str)
        or not j_tx.strip()
        or not isinstance(target.transcript_path, str)
        or not target.transcript_path.strip()
        or not winpath.is_same_path(j_tx.strip(), target.transcript_path.strip())
    ):
        return False, "target_binding_mismatch"

    # 5. lastStepIndex
    j_step = job.get("lastStepIndex")
    if (
        isinstance(j_step, bool)
        or not isinstance(j_step, int)
        or isinstance(target.baseline_step_index, bool)
        or j_step != target.baseline_step_index
    ):
        return False, "target_binding_mismatch"

    # 6. fileSize
    j_size = job.get("fileSize")
    if (
        isinstance(j_size, bool)
        or not isinstance(j_size, int)
        or isinstance(target.baseline_file_size, bool)
        or j_size != target.baseline_file_size
    ):
        return False, "target_binding_mismatch"

    # 7. prefixSha256 (both sides required, non-empty, equal case-insensitively)
    j_sha = job.get("prefixSha256")
    t_sha = target.baseline_prefix_sha256
    if (
        not isinstance(j_sha, str)
        or not j_sha.strip()
        or not isinstance(t_sha, str)
        or not t_sha.strip()
        or j_sha.strip().lower() != t_sha.strip().lower()
    ):
        return False, "target_binding_mismatch"

    # 8. stopTs (strict presence/None symmetry and exact numeric equality)
    j_stop = job.get("stopTs")
    t_stop = target.stop_ts
    if (j_stop is None) != (t_stop is None):
        return False, "target_binding_mismatch"
    if j_stop is not None:
        if (
            isinstance(j_stop, bool)
            or not isinstance(j_stop, (int, float))
            or isinstance(t_stop, bool)
            or not isinstance(t_stop, (int, float))
        ):
            return False, "target_binding_mismatch"
        jf = float(j_stop)
        tf = float(t_stop)
        if not math.isfinite(jf) or jf <= 0.0 or not math.isfinite(tf) or tf <= 0.0 or jf != tf:
            return False, "target_binding_mismatch"

    return True, "ok"


def _dict_target_matches_job(expected: dict[str, Any], job: dict[str, Any]) -> bool:
    """Validate every specified field in an expected_target dict against job (including None symmetry)."""
    if not isinstance(expected, dict) or not isinstance(job, dict):
        return False
    if "cid" in expected:
        if expected["cid"] is None or job.get("cid") != expected["cid"]:
            return False
    if "appDir" in expected:
        if expected["appDir"] is None or job.get("appDir") != expected["appDir"]:
            return False
    if "channel" in expected or "storeChannel" in expected:
        e_ch = expected.get("channel")
        e_sc = expected.get("storeChannel")
        if "channel" in expected and "storeChannel" in expected and e_ch != e_sc:
            return False
        eff_e = e_ch if "channel" in expected else e_sc
        j_ch = job.get("channel")
        j_sc = job.get("storeChannel")
        if j_ch is not None and j_sc is not None and j_ch != j_sc:
            return False
        eff_j = j_ch if j_ch is not None else j_sc
        if eff_e is None or eff_j != eff_e:
            return False
    if "transcriptPath" in expected:
        e_tx = expected["transcriptPath"]
        j_tx = job.get("transcriptPath")
        if (
            not isinstance(e_tx, str)
            or not e_tx.strip()
            or not isinstance(j_tx, str)
            or not j_tx.strip()
            or not winpath.is_same_path(e_tx.strip(), j_tx.strip())
        ):
            return False
    if "lastStepIndex" in expected:
        e_step = expected["lastStepIndex"]
        j_step = job.get("lastStepIndex")
        if (
            isinstance(e_step, bool)
            or not isinstance(e_step, int)
            or isinstance(j_step, bool)
            or not isinstance(j_step, int)
            or e_step != j_step
        ):
            return False
    if "fileSize" in expected:
        e_size = expected["fileSize"]
        j_size = job.get("fileSize")
        if (
            isinstance(e_size, bool)
            or not isinstance(e_size, int)
            or isinstance(j_size, bool)
            or not isinstance(j_size, int)
            or e_size != j_size
        ):
            return False
    if "prefixSha256" in expected:
        e_sha = expected["prefixSha256"]
        j_sha = job.get("prefixSha256")
        if (
            not isinstance(e_sha, str)
            or not e_sha.strip()
            or not isinstance(j_sha, str)
            or not j_sha.strip()
            or e_sha.strip().lower() != j_sha.strip().lower()
        ):
            return False
    if "stopTs" in expected:
        e_stop = expected["stopTs"]
        j_stop = job.get("stopTs")
        if (e_stop is None) != (j_stop is None):
            return False
        if e_stop is not None:
            if (
                isinstance(e_stop, bool)
                or not isinstance(e_stop, (int, float))
                or isinstance(j_stop, bool)
                or not isinstance(j_stop, (int, float))
            ):
                return False
            ef = float(e_stop)
            jf = float(j_stop)
            if not math.isfinite(ef) or ef <= 0.0 or not math.isfinite(jf) or jf <= 0.0 or ef != jf:
                return False
    return True


def _sync_caller_state(caller_state: Any, disk_state: dict[str, Any]) -> None:
    """Mirror authoritative disk_state back into a caller's state dict after execution (never read on entry)."""
    if isinstance(caller_state, dict) and caller_state is not disk_state:
        caller_state.clear()
        caller_state.update(disk_state)


@dataclass(frozen=True)
class CompactionTarget:
    """Single immutable target binding shared by final_send_gate() and ACP execution."""

    cid: str
    app_dir: str
    channel: str
    store_root: str
    transcript_path: str
    cwd: str
    baseline_step_index: int
    baseline_file_size: int
    baseline_prefix_sha256: str
    tokens: int
    plugin_root: str = ""
    stop_ts: float | None = None

    def to_gate_job(self) -> dict[str, Any]:
        job: dict[str, Any] = {
            "cid": self.cid,
            "appDir": self.app_dir,
            "storeChannel": self.channel,
            "channel": self.channel,
            "storeRoot": self.store_root,
            "transcriptPath": self.transcript_path,
            "cwd": self.cwd,
            "lastStepIndex": self.baseline_step_index,
            "fileSize": self.baseline_file_size,
            "prefixSha256": self.baseline_prefix_sha256,
            "tokens": self.tokens,
            "pluginRoot": self.plugin_root,
        }
        if self.stop_ts is not None:
            job["stopTs"] = self.stop_ts
        return job


@dataclass(frozen=True)
class GateResult:
    """Authoritative result of final_send_gate() evaluation."""

    ok: bool
    status: str  # ok, skipped, pending_manual, disabled, unavailable, none, skip_cwd
    reason: str
    now: float = 0.0
    cid: str = ""
    app_dir: str = ""
    store_root: str = ""
    transcript_path: str = ""
    cwd: str = ""
    tokens: int = 0
    baseline_step_index: int = -1
    baseline_file_size: int = 0
    baseline_prefix_sha256: str = ""
    agy_bin: str | None = None
    channel_entry: dict[str, Any] | None = None


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: str
    steps: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class TransactionResult:
    status: str  # ok, pending_manual, unresolved, error, skipped, disabled, none
    reason: str
    rejected_server_requests: list[str] = field(default_factory=list)


def float_env(
    name: str,
    default: float,
    environ: dict[str, str] | None = None,
) -> float:
    raw = agc_env.str_env(name, "", environ)
    if not raw:
        return float(default)
    try:
        return float(raw)
    except (ValueError, TypeError):
        return float(default)


def kill_process_tree(pid: int) -> None:
    """Terminate only the subprocess tree rooted at pid."""
    if not isinstance(pid, int) or pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
                creationflags=CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.SubprocessError):
            pass


def sanitize_expected_delta_types(types: Iterable[str] | None) -> set[str]:
    """Return allowed delta step types while unconditionally excluding model/tool types."""
    if not types:
        return set(DEFAULT_EXPECTED_DELTA_TYPES)
    allowed: set[str] = set()
    for t in types:
        if not isinstance(t, str):
            continue
        norm = t.strip()
        if not norm:
            continue
        upper = norm.upper()
        if upper in FORBIDDEN_DELTA_TYPES or "TOOL" in upper:
            continue
        allowed.add(norm)
    allowed.add("CHECKPOINT")
    return allowed


def evaluate_delta(
    steps: list[dict[str, Any]],
    expected_delta_types: Iterable[str] | None = None,
    *,
    baseline_step_index: int | None = None,
) -> tuple[str, str]:
    """Evaluate all post-baseline delta steps against expectedDeltaTypes whitelist and strict step monotonicity.

    Returns:
      - ("failed", reason): any non-whitelisted step (including PLANNER_RESPONSE or tool steps
        before OR after CHECKPOINT), invalid user input, non-monotonic/duplicate step_index, or failed checkpoint.
      - ("candidate_ok", "checkpoint_observed"): every step is whitelisted, step_index is strictly
        increasing, and at least one structured completed CHECKPOINT exists.
      - ("pending", "checkpoint_in_progress"): checkpoint present but still running.
      - ("waiting", "no_checkpoint_yet"): all observed steps are whitelisted but no CHECKPOINT yet.
    """
    allowed = sanitize_expected_delta_types(expected_delta_types)
    saw_done_checkpoint = False
    saw_pending_checkpoint = False
    prev_step_idx: int | None = baseline_step_index

    for st in steps:
        if not isinstance(st, dict):
            return "failed", "invalid_step_object"
        step_idx = st.get("step_index")
        if not isinstance(step_idx, int) or isinstance(step_idx, bool) or step_idx < 0:
            return "failed", "unindexed_delta_step"
        if prev_step_idx is not None and step_idx <= prev_step_idx:
            return "failed", "non_monotonic_delta_step"
        prev_step_idx = step_idx

        stype = st.get("type")
        if not isinstance(stype, str) or not stype:
            return "failed", "missing_step_type"

        upper = stype.upper()
        if upper == "PLANNER_RESPONSE" or upper in FORBIDDEN_DELTA_TYPES or "TOOL" in upper:
            return "failed", f"forbidden_step_type:{_safe_token_ident(stype)}"
        if st.get("tool_calls"):
            return "failed", "unexpected_tool_calls"

        if stype not in allowed:
            return "failed", f"unexpected_step_type:{_safe_token_ident(stype)}"

        if stype == "USER_INPUT":
            if not store.is_exact_compact_command(st.get("content")):
                return "failed", "unexpected_user_input"
        elif stype == "CHECKPOINT":
            status = st.get("status")
            if status in (None, "", "DONE"):
                saw_done_checkpoint = True
            elif status in ("RUNNING", "PENDING", "IN_PROGRESS"):
                saw_pending_checkpoint = True
            else:
                return "failed", f"checkpoint_bad_status:{_safe_token_ident(status)}"

    if saw_done_checkpoint:
        return "candidate_ok", "checkpoint_observed"
    if saw_pending_checkpoint:
        return "pending", "checkpoint_in_progress"
    return "waiting", "no_checkpoint_yet"


def observe_compaction_delta(
    transcript_path: str,
    baseline_step_index: int,
    baseline_file_size: int,
    expected_delta_types: Iterable[str] | None,
    *,
    verify_timeout_sec: float,
    verify_stable_sec: float,
    baseline_prefix_sha256: str | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> VerifyResult:
    """Observe transcript delta after session/prompt returns until stable window completes or timeout.

    Never declares success on the first observation of CHECKPOINT when verify_stable_sec > 0;
    exits promptly once stable_sec elapses without changes, and fails immediately if any
    non-whitelisted step or unattributable file change appears before or after CHECKPOINT.
    """
    deadline = monotonic_fn() + max(0.0, verify_timeout_sec)
    stable_window = max(0.0, verify_stable_sec)
    poll_interval = min(0.25, max(0.02, stable_window / 5.0)) if stable_window > 0 else 0.05

    stable_since: float | None = None
    last_sig: tuple[Any, ...] | None = None
    last_steps: list[dict[str, Any]] = []

    while True:
        now = monotonic_fn()
        res = store.read_steps_after(
            transcript_path,
            baseline_step_index,
            baseline_file_size,
            baseline_prefix_sha256=baseline_prefix_sha256,
        )
        if res.truncated or (not res.ok and not res.partial):
            return VerifyResult(ok=False, reason=res.reason, steps=res.steps)

        if res.partial:
            stable_since = None
            last_sig = None
        else:
            last_steps = res.steps
            verdict, detail = evaluate_delta(
                res.steps,
                expected_delta_types,
                baseline_step_index=baseline_step_index,
            )
            if verdict == "failed":
                return VerifyResult(ok=False, reason=detail, steps=res.steps)

            sig = (
                res.file_size,
                tuple(
                    (
                        s.get("step_index"),
                        s.get("type"),
                        s.get("status"),
                        s.get("content"),
                    )
                    for s in res.steps
                ),
            )
            if verdict == "candidate_ok":
                if sig != last_sig or stable_since is None:
                    last_sig = sig
                    stable_since = now
                if stable_window == 0.0 or (now - stable_since >= stable_window):
                    return VerifyResult(
                        ok=True,
                        reason="checkpoint_verified",
                        steps=res.steps,
                    )
            else:
                stable_since = None
                last_sig = sig

        remaining = deadline - monotonic_fn()
        if remaining <= 0:
            return VerifyResult(ok=False, reason="verify_timeout", steps=last_steps)

        if stable_since is not None:
            until_stable = max(0.0, (stable_since + stable_window) - monotonic_fn())
            sleep_time = min(poll_interval, remaining, max(0.01, until_stable))
        else:
            sleep_time = min(poll_interval, remaining)
        sleep_fn(sleep_time)


class AcpClient:
    """Line-delimited JSON-RPC 2.0 ACP client over stdio with dual-thread pipe draining."""

    def __init__(
        self,
        agy_bin: str,
        gemini_dir: str,
        app_dir: str,
        cwd: str,
        *,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._agy_bin = agy_bin
        self._gemini_dir = gemini_dir
        self._app_dir = app_dir
        self._cwd = cwd
        self._environ = dict(os.environ) if environ is None else dict(environ)
        self._proc: subprocess.Popen[bytes] | None = None
        self._events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stderr_tail: deque[str] = deque(maxlen=64)
        self._notification_count = 0
        self._next_id = 0
        self.rejected_server_requests: list[str] = []
        self.last_gate_result: GateResult | None = None

    def start(self) -> None:
        agc_env.assert_not_real_root(self._agy_bin, self._environ)
        cmd = [
            self._agy_bin,
            "acp",
            "--stdio",
            "--gemini-dir",
            self._gemini_dir,
            "--app-data-dir",
            self._app_dir,
        ]
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self._cwd,
                env=self._environ,
                creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
        except OSError as exc:
            raise AcpTransportError("acp_spawn_failed") from exc

        self._stdout_thread = threading.Thread(
            target=self._drain_stdout,
            name="agc-acp-stdout",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name="agc-acp-stderr",
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()

    def _drain_stdout(self) -> None:
        proc = self._proc
        stream = proc.stdout if proc is not None else None
        if stream is None:
            self._events.put(("eof", None))
            return
        try:
            while True:
                raw_line = stream.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", "replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue

                has_id = "id" in msg and msg["id"] is not None
                has_method = isinstance(msg.get("method"), str) and bool(msg.get("method"))
                if has_id and has_method:
                    # Server-initiated JSON-RPC request (e.g. session/request_permission)
                    self._events.put(("server_request", msg))
                elif has_id:
                    # JSON-RPC response to one of our requests
                    self._events.put(("response", msg))
                else:
                    # Notification: drain without unbounded buffering
                    self._notification_count += 1
        except (OSError, ValueError):
            pass
        finally:
            self._events.put(("eof", None))

    def _drain_stderr(self) -> None:
        proc = self._proc
        stream = proc.stderr if proc is not None else None
        if stream is None:
            return
        try:
            while True:
                raw_line = stream.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", "replace").rstrip("\r\n")
                if text:
                    self._stderr_tail.append(text[:512])
        except (OSError, ValueError):
            pass

    def _abort_on_timeout(self) -> None:
        """Terminate our subprocess tree and close stdin to unblock a stalled write thread."""
        proc = self._proc
        if proc is None:
            return
        try:
            if getattr(proc, "pid", -1) > 0 and proc.poll() is None:
                kill_process_tree(proc.pid)
        except Exception:
            pass
        stdin_stream = getattr(proc, "stdin", None)
        if stdin_stream is not None:
            try:
                stdin_stream.close()
            except Exception:
                pass

    def _send_json(
        self,
        obj: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise AcpTransportError("acp_stdin_unavailable")
        if deadline is not None and (deadline - time.monotonic()) <= 0:
            raise AcpTimeoutError("acp_timeout:stdin_write", write_started=False)

        data = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        # Recheck deadline immediately after JSON encoding before starting writer thread
        if deadline is not None and (deadline - time.monotonic()) <= 0:
            raise AcpTimeoutError("acp_timeout:stdin_write", write_started=False)

        stdin_stream = proc.stdin
        write_lock = threading.Lock()
        write_state = {"cancelled": False, "started": False, "timed_out": False}
        write_err: list[BaseException] = []
        write_done = threading.Event()

        def _do_write() -> None:
            try:
                with write_lock:
                    if write_state["cancelled"] or (
                        deadline is not None and (deadline - time.monotonic()) <= 0
                    ):
                        write_state["timed_out"] = True
                        return
                    write_state["started"] = True
                stdin_stream.write(data)
                stdin_stream.flush()
            except BaseException as exc:  # noqa: BLE001
                write_err.append(exc)
            finally:
                write_done.set()

        writer = threading.Thread(target=_do_write, name="agc-acp-stdin", daemon=True)
        writer.start()

        if deadline is None:
            writer.join()
        else:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                writer.join(timeout=remaining)
            if not write_done.is_set():
                with write_lock:
                    did_start = write_state["started"]
                    if not did_start:
                        write_state["cancelled"] = True
                self._abort_on_timeout()
                writer.join(timeout=0.5)
                raise AcpTimeoutError("acp_timeout:stdin_write", write_started=did_start)
            if write_state["timed_out"]:
                raise AcpTimeoutError("acp_timeout:stdin_write", write_started=False)

        if write_err:
            raise AcpTransportError("acp_stdin_write_failed") from write_err[0]

    def _reject_server_request(
        self,
        msg: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> None:
        method = str(msg.get("method", ""))
        self.rejected_server_requests.append(method)
        reply = {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "error": {
                "code": -32000,
                "message": "Server request rejected by agy-guard-compact",
            },
        }
        try:
            self._send_json(reply, deadline=deadline)
        except AcpTransportError:
            pass

    def _request(
        self,
        method: str,
        params: dict[str, Any],
        deadline: float,
        *,
        _verified_gate: GateResult | None = None,
    ) -> Any:
        safe_method = _safe_method_name(method)
        if method == "session/prompt":
            if not isinstance(_verified_gate, GateResult) or not _verified_gate.ok:
                raise AcpPreWriteCancelledError(
                    GateResult(ok=False, status="skipped", reason="missing_final_send_gate")
                )
        if (deadline - time.monotonic()) <= 0:
            raise AcpTimeoutError(f"acp_timeout:{safe_method}", write_started=False)

        self._next_id += 1
        req_id = self._next_id
        try:
            self._send_json(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": method,
                    "params": params,
                },
                deadline=deadline,
            )
        except AcpTimeoutError as exc:
            raise AcpTimeoutError(
                f"acp_timeout:{safe_method}",
                write_started=exc.write_started,
            ) from exc

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AcpTimeoutError(f"acp_timeout:{safe_method}", write_started=True)
            try:
                kind, payload = self._events.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                continue

            if kind == "eof":
                raise AcpTransportError(f"acp_eof:{safe_method}")
            if kind == "server_request":
                try:
                    self._reject_server_request(payload, deadline=deadline)
                except AcpTimeoutError as exc:
                    raise AcpTimeoutError(
                        f"acp_timeout:{safe_method}",
                        write_started=True,
                    ) from exc
                continue
            if kind == "response" and payload.get("id") == req_id:
                if "error" in payload and payload["error"] is not None:
                    err = payload["error"]
                    code = err.get("code") if isinstance(err, dict) else None
                    code_str = (
                        str(code)
                        if isinstance(code, int) and not isinstance(code, bool)
                        else "unknown"
                    )
                    raise AcpRpcError(f"acp_rpc_error:{safe_method}:code={code_str}")
                return payload.get("result")

    def initialize(self, deadline: float) -> Any:
        return self._request(
            "initialize",
            {"protocolVersion": 1, "clientCapabilities": {}},
            deadline,
        )

    def session_load(self, cid: str, cwd: str, deadline: float) -> Any:
        return self._request(
            "session/load",
            {"sessionId": cid, "cwd": cwd, "mcpServers": []},
            deadline,
        )

    def _session_prompt_compact(
        self,
        cid: str,
        deadline: float,
        *,
        gate_job: dict[str, Any] | None = None,
        gate_ctx: dict[str, Any] | None = None,
        now_fn: Callable[[], float] = time.time,
        _tx_token: object | None = None,
        _save_state_fn: Callable[..., None] | None = None,
    ) -> Any:
        """Private bottom-layer /compact writer enforcing lock, disk state/recovery, prompt_sent persist, and 3-stage gate."""
        if (deadline - time.monotonic()) <= 0:
            raise AcpTimeoutError("acp_timeout:session/prompt", write_started=False)

        raw_ctx: dict[str, Any] = dict(gate_ctx) if isinstance(gate_ctx, dict) else {}
        env_raw = raw_ctx.get("environ") if raw_ctx.get("environ") is not None else raw_ctx.get("env")
        gate_env = self._environ if env_raw is None else env_raw
        persist = _save_state_fn or state_mod.save_state

        # Step 1: Acquire reentrant GlobalLock (cross-process mutex)
        with lock_mod.GlobalLock(environ=gate_env) as fl:
            if not fl.acquired:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="global_lock_busy",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            # Step 2: Reload state.json strictly from disk (NEVER trust caller/cached state)
            # and run unified stale inFlight recovery before anything else.
            try:
                disk_state = state_mod.load_state(gate_env)
            except state_mod.StateCorruptError:
                handle_state_corrupt(gate_env)
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="state_corrupt",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            disk_in_flight = disk_state.get("inFlight")
            if disk_in_flight is not None:
                is_own_pre_prompt = _in_flight_matches_token(
                    disk_in_flight,
                    _tx_token,
                    "pre_prompt",
                    _ACTIVE_PRE_PROMPT_TOKENS,
                )
                if not is_own_pre_prompt:
                    stale_phase = (
                        disk_in_flight.get("phase") if isinstance(disk_in_flight, dict) else None
                    )
                    try:
                        recover_stale_in_flight(
                            disk_state,
                            gate_env,
                            now=_safe_clock_now(now_fn, time.time()),
                        )
                    except state_mod.StateCorruptError:
                        handle_state_corrupt(gate_env)
                        raise AcpPreWriteCancelledError(
                            GateResult(
                                ok=False,
                                status="skipped",
                                reason="state_corrupt",
                                cid=cid,
                                app_dir=self._app_dir,
                            )
                        )
                    if (
                        stale_phase == "prompt_sent"
                        or disk_state.get("channelHealth", {}).get("acp", {}).get("disabled") is True
                    ):
                        safe_r = sanitize_error_reason(
                            disk_state.get("channelHealth", {}).get("acp", {}).get("reason")
                            or "unresolved:stale_in_flight:prompt_sent"
                        )
                        raise AcpPreWriteCancelledError(
                            GateResult(
                                ok=False,
                                status="disabled",
                                reason=safe_r or "unresolved:stale_in_flight:prompt_sent",
                                cid=cid,
                                app_dir=self._app_dir,
                            )
                        )
                    raise AcpPreWriteCancelledError(
                        GateResult(
                            ok=False,
                            status="skipped",
                            reason="stale_in_flight_recovered",
                            cid=cid,
                            app_dir=self._app_dir,
                        )
                    )

            # Step 3: Reload channels.json from disk and refuse disabled / duplicate / invalid inputs
            # BEFORE persisting prompt_sent.
            acp_health = disk_state.get("channelHealth", {}).get("acp", {})
            if not isinstance(acp_health, dict) or not isinstance(acp_health.get("disabled"), bool):
                handle_state_corrupt(gate_env)
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="disabled",
                        reason="channel_health_corrupt",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            if acp_health["disabled"] is True:
                safe_r = sanitize_error_reason(acp_health.get("reason") or "channel_disabled")
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="disabled",
                        reason=safe_r or "channel_disabled",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            try:
                disk_channels = state_mod.load_channels(gate_env)
            except state_mod.ChannelsCorruptError:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="channels_corrupt",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            ch_entry_disk = disk_channels.get("channels", {}).get(self._app_dir)
            if not isinstance(ch_entry_disk, dict) or ch_entry_disk.get("enabled") is not True:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="pending_manual",
                        reason="channel_not_enabled",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            ok_rst_pre, eff_rst_pre = _extract_effective_reset_at(
                disk_state, disk_channels, ch_entry_disk
            )
            if not ok_rst_pre:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="pending_manual",
                        reason="invalid_reset_at",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            ok_ch_rst_pre, ch_rst_reason_pre = _check_channel_entry_against_reset_at(
                ch_entry_disk, eff_rst_pre
            )
            if not ok_ch_rst_pre:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="pending_manual",
                        reason=ch_rst_reason_pre,
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            if not isinstance(gate_job, dict):
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="missing_gate_job",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            checked_job = dict(gate_job)
            if (
                not store.is_valid_conversation_id(cid)
                or self._app_dir not in discover.STANDARD_APP_DIRS
                or checked_job.get("cid") != cid
                or checked_job.get("appDir") != self._app_dir
            ):
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="target_binding_mismatch",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            raw_sc = checked_job.get("storeChannel")
            raw_ch = checked_job.get("channel")
            if raw_sc is not None and raw_ch is not None and str(raw_sc) != str(raw_ch):
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="target_binding_mismatch",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            eff_job_ch = str(raw_sc if raw_sc is not None else (raw_ch if raw_ch is not None else "acp"))
            if eff_job_ch != "acp":
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="none",
                        reason="unsupported_store",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            baseline_step = checked_job.get("lastStepIndex")
            if isinstance(baseline_step, bool) or not isinstance(baseline_step, int) or baseline_step < 0:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="invalid_last_step_index",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            baseline_size = checked_job.get("fileSize")
            if isinstance(baseline_size, bool) or not isinstance(baseline_size, int) or baseline_size <= 0:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="invalid_file_size",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            prefix_sha = checked_job.get("prefixSha256")
            if not store.is_valid_sha256_hex(prefix_sha):
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="invalid_prefix_sha256",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            prefix_sha_norm = prefix_sha.strip().lower()

            existing_target = (
                raw_ctx.get("expected_target")
                if raw_ctx.get("expected_target") is not None
                else raw_ctx.get("target")
            )
            if isinstance(existing_target, CompactionTarget):
                ok_tm, _ = _targets_strictly_match(existing_target, checked_job)
                if (
                    not ok_tm
                    or existing_target.cid != cid
                    or existing_target.app_dir != self._app_dir
                    or existing_target.channel != "acp"
                ):
                    raise AcpPreWriteCancelledError(
                        GateResult(
                            ok=False,
                            status="skipped",
                            reason="target_binding_mismatch",
                            cid=cid,
                            app_dir=self._app_dir,
                        )
                    )
            elif isinstance(existing_target, dict):
                if not _dict_target_matches_job(existing_target, checked_job):
                    raise AcpPreWriteCancelledError(
                        GateResult(
                            ok=False,
                            status="skipped",
                            reason="target_binding_mismatch",
                            cid=cid,
                            app_dir=self._app_dir,
                        )
                    )
                if (
                    ("cid" in existing_target and existing_target["cid"] != cid)
                    or ("appDir" in existing_target and existing_target["appDir"] != self._app_dir)
                    or (
                        "channel" in existing_target
                        and existing_target["channel"] != "acp"
                    )
                ):
                    raise AcpPreWriteCancelledError(
                        GateResult(
                            ok=False,
                            status="skipped",
                            reason="target_binding_mismatch",
                            cid=cid,
                            app_dir=self._app_dir,
                        )
                    )
            elif existing_target is not None:
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="target_binding_mismatch",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            pre_now = _safe_clock_now(now_fn, time.time())
            cooldown_sec = float_env("AGC_COOLDOWN_SEC", agc_env.DEFAULT_COOLDOWN_SEC, gate_env)
            blocked_pre, block_reason_pre = is_dedup_or_cooldown_blocked(
                disk_state,
                self._app_dir,
                cid,
                baseline_step,
                now=pre_now,
                cooldown_sec=cooldown_sec,
            )
            if blocked_pre:
                if block_reason_pre == "state_corrupt":
                    handle_state_corrupt(gate_env)
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason=block_reason_pre,
                        now=pre_now,
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            if (deadline - time.monotonic()) <= 0:
                raise AcpTimeoutError("acp_timeout:session/prompt", write_started=False)

            # Step 4: Atomically persist inFlight(phase="prompt_sent") with full identity + fsync
            raw_tokens = checked_job.get("tokens")
            tokens_before = (
                raw_tokens
                if isinstance(raw_tokens, int) and not isinstance(raw_tokens, bool) and raw_tokens >= 0
                else 0
            )
            started_at = pre_now
            if isinstance(disk_in_flight, dict):
                prev_started = disk_in_flight.get("startedAt")
                if (
                    isinstance(prev_started, (int, float))
                    and not isinstance(prev_started, bool)
                    and math.isfinite(float(prev_started))
                    and float(prev_started) > 0.0
                ):
                    started_at = float(prev_started)

            disk_state["inFlight"] = {
                "cid": cid,
                "appDir": self._app_dir,
                "channel": "acp",
                "baselineLastStepIndex": baseline_step,
                "baselineFileSize": baseline_size,
                "baselinePrefixSha256": prefix_sha_norm,
                "tokensBefore": tokens_before,
                "phase": "prompt_sent",
                "startedAt": started_at,
            }
            try:
                persist(disk_state, gate_env)
            except OSError as exc:
                disk_state["inFlight"] = disk_in_flight
                raise _AcpPromptSentPersistError("prompt_sent_persist_failed") from exc

            def _rollback_own_prompt_sent() -> None:
                disk_state["inFlight"] = None
                try:
                    persist(disk_state, gate_env)
                except OSError:
                    agc_log.get_logger("compact.channels", gate_env).error(
                        "Failed to roll back provably-unsent prompt_sent inFlight for %s:%s",
                        self._app_dir,
                        cid,
                    )

            writer_token = object()
            with _ACTIVE_TOKENS_LOCK:
                _ACTIVE_PROMPT_SENT_TOKENS[writer_token] = (
                    self._app_dir,
                    cid,
                    baseline_step,
                    started_at,
                )

            # Step 5: Execute full 3-stage final_send_gate (Stage 3 strict 5-step order:
            #   1. disk state reload + full schema validation + channelHealth/inFlight/resetAt
            #   2. live config.json enabled.is_plugin_enabled (LAST file I/O before stdin.write)
            #   3. fresh cur_now = float(now_fn())
            #   4. pure in-memory freshness/idle/TTL/single-key dedup & cooldown
            #   5. immediate stdin.write + flush below — zero I/O after step 2!)
            checked_ctx: dict[str, Any] = dict(raw_ctx)
            checked_ctx["environ"] = gate_env
            checked_ctx["state"] = disk_state
            checked_ctx.pop("channels_data", None)
            checked_ctx.pop("channelsData", None)
            checked_ctx["reload_channels"] = True
            checked_ctx["check_enabled"] = True
            checked_ctx["check_sqlite"] = True
            checked_ctx["_reload_state_disk"] = True
            checked_ctx["_writer_in_flight_token"] = writer_token
            if isinstance(existing_target, CompactionTarget):
                checked_ctx["expected_target"] = existing_target
            elif isinstance(existing_target, dict):
                merged_target = dict(existing_target)
                merged_target["cid"] = cid
                merged_target["appDir"] = self._app_dir
                merged_target["channel"] = "acp"
                checked_ctx["expected_target"] = merged_target
            else:
                checked_ctx["expected_target"] = {
                    "cid": cid,
                    "appDir": self._app_dir,
                    "channel": "acp",
                }

            try:
                gate_res = final_send_gate(checked_job, checked_ctx, now_fn=now_fn)
            except BaseException:
                _rollback_own_prompt_sent()
                raise
            finally:
                with _ACTIVE_TOKENS_LOCK:
                    _ACTIVE_PROMPT_SENT_TOKENS.pop(writer_token, None)

            if not isinstance(gate_res, GateResult):
                _rollback_own_prompt_sent()
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="invalid_pre_write_gate_result",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )
            if not gate_res.ok:
                _rollback_own_prompt_sent()
                raise AcpPreWriteCancelledError(gate_res)
            if gate_res.cid != cid or gate_res.app_dir != self._app_dir:
                _rollback_own_prompt_sent()
                raise AcpPreWriteCancelledError(
                    GateResult(
                        ok=False,
                        status="skipped",
                        reason="target_binding_mismatch",
                        cid=cid,
                        app_dir=self._app_dir,
                    )
                )

            if (deadline - time.monotonic()) <= 0:
                _rollback_own_prompt_sent()
                raise AcpTimeoutError("acp_timeout:session/prompt", write_started=False)

            # Step 6: Immediately execute stdin.write + flush (zero callbacks, zero slow I/O after Stage 3)
            self.last_gate_result = gate_res
            try:
                return self._request(
                    "session/prompt",
                    {
                        "sessionId": cid,
                        "prompt": [{"type": "text", "text": "/compact"}],
                    },
                    deadline,
                    _verified_gate=gate_res,
                )
            except AcpTimeoutError as exc:
                if not exc.write_started:
                    _rollback_own_prompt_sent()
                raise

    def close(self, *, force_kill: bool = False) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass

        if force_kill:
            if proc.poll() is None:
                kill_process_tree(proc.pid)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        else:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    kill_process_tree(proc.pid)
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                            proc.wait(timeout=2.0)
                        except (OSError, subprocess.SubprocessError):
                            pass

        for thread in (self._stdout_thread, self._stderr_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=2.0)

        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def handle_state_corrupt(environ: dict[str, str] | None = None) -> None:
    """Disable all configured channels when state.json is corrupt without rebuilding state.json."""
    logger = agc_log.get_logger("compact.channels", environ)
    logger.error("state.json is corrupt; disabling all compaction channels pending manual review")
    try:
        ch_path = state_mod.channels_file_path(environ)
        if not os.path.exists(ch_path):
            return
        ch_data = state_mod.load_channels(environ)
        changed = False
        for app_dir, rec in ch_data.get("channels", {}).items():
            if isinstance(rec, dict) and rec.get("enabled") is True:
                rec["enabled"] = False
                rec["disabledReason"] = "state_corrupt"
                changed = True
        if changed:
            state_mod.save_channels(ch_data, environ)
    except Exception as exc:
        logger.error("Failed to disable channels after state corruption: %s", exc)


def recover_stale_in_flight(
    state: dict[str, Any],
    environ: dict[str, str] | None = None,
    *,
    now: float | None = None,
) -> bool:
    """Resolve any leftover inFlight record on startup according to its phase.

    - N3: Malformed or incomplete inFlight (missing cid/appDir/channel/phase/baselineLastStepIndex/startedAt)
      raises StateCorruptError without mutating state or fabricating step 0.
    - phase == 'pre_prompt': provably not sent -> clear inFlight, count consecutiveErrors (>=3 disables).
    - phase == 'prompt_sent': possibly sent -> mark unresolved permanently & disable channel.
    Returns True if a stale inFlight was recovered.
    """
    inf = state.get("inFlight")
    if inf is None:
        return False

    # Validate strictly BEFORE any mutation (raises StateCorruptError on malformed inFlight).
    state_mod.validate_in_flight(inf)

    ch_health = state.get("channelHealth")
    acp_health = ch_health.get("acp") if isinstance(ch_health, dict) else None
    if not isinstance(acp_health, dict) or not isinstance(acp_health.get("disabled"), bool):
        raise state_mod.StateCorruptError("state.json 'channelHealth.acp' is missing or invalid")

    ts = time.time() if now is None else float(now)
    if not math.isfinite(ts) or ts <= 0.0:
        ts = time.time()

    phase = inf["phase"]
    cid = inf["cid"]
    app_dir = inf["appDir"]
    inf_channel = inf["channel"]
    baseline_idx = inf["baselineLastStepIndex"]
    raw_tokens = inf.get("tokensBefore")
    tokens_before = (
        raw_tokens
        if isinstance(raw_tokens, int) and not isinstance(raw_tokens, bool) and raw_tokens >= 0
        else 0
    )
    key = state_mod.make_compacted_key(app_dir, cid)
    logger = agc_log.get_logger("compact.channels", environ)

    state["inFlight"] = None
    if phase == "pre_prompt":
        acp_health["consecutiveErrors"] = int(acp_health.get("consecutiveErrors", 0)) + 1
        if acp_health["consecutiveErrors"] >= MAX_CONSECUTIVE_PRE_PROMPT_ERRORS:
            acp_health["disabled"] = True
            acp_health["reason"] = "consecutive_pre_prompt_errors"
        state_mod.set_compacted_record(
            state,
            key,
            {
                "cid": cid,
                "appDir": app_dir,
                "channel": inf_channel,
                "status": "error",
                "lastStepIndex": baseline_idx,
                "attemptedAt": ts,
                "tokensBefore": tokens_before,
                "detail": "stale_in_flight_pre_prompt",
            },
        )
        logger.warning("Recovered stale pre_prompt inFlight for %s", key)
    else:
        acp_health["disabled"] = True
        acp_health["reason"] = "unresolved:stale_in_flight:prompt_sent"
        state_mod.set_compacted_record(
            state,
            key,
            {
                "cid": cid,
                "appDir": app_dir,
                "channel": inf_channel,
                "status": "unresolved",
                "lastStepIndex": baseline_idx,
                "attemptedAt": ts,
                "tokensBefore": tokens_before,
                "detail": "stale_in_flight:prompt_sent",
            },
        )
        logger.error(
            "Recovered stale prompt_sent inFlight for %s -> unresolved; channel disabled",
            key,
        )

    state_mod.save_state(state, environ)
    return True


def _validate_expected_delta_types_field(raw: Any) -> bool:
    if not isinstance(raw, list) or not raw:
        return False
    has_checkpoint = False
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            return False
        norm = item.strip()
        upper = norm.upper()
        if upper in FORBIDDEN_DELTA_TYPES or "TOOL" in upper:
            return False
        if norm == "CHECKPOINT":
            has_checkpoint = True
    return has_checkpoint


def _resolve_channel_eligibility_with_bin(
    app_dir: str,
    store_channel: str,
    state: dict[str, Any],
    channels_data: dict[str, Any],
    environ: dict[str, str] | None = None,
) -> tuple[str, str, dict[str, Any] | None, str | None]:
    """Compute effective channel status and live agy binary path with fresh version probes (no caching)."""
    if store_channel != "acp" or app_dir not in discover.STANDARD_APP_DIRS:
        return "none", "unsupported_store", None, None

    ch_health = state.get("channelHealth")
    acp_health = ch_health.get("acp") if isinstance(ch_health, dict) else None
    if not isinstance(acp_health, dict) or not isinstance(acp_health.get("disabled"), bool):
        return "disabled", "channel_health_corrupt", None, None
    if acp_health["disabled"] is True:
        safe_reason = sanitize_error_reason(acp_health.get("reason") or "channel_disabled")
        return "disabled", safe_reason or "channel_disabled", None, None

    ch_map = channels_data.get("channels", {})
    entry = ch_map.get(app_dir) if isinstance(ch_map, dict) else None
    if not isinstance(entry, dict):
        return "pending_manual", "no_verification_record", None, None
    if entry.get("enabled") is not True:
        return "pending_manual", "channel_not_enabled", None, None
    if entry.get("channel") != "acp":
        return "pending_manual", "invalid_channel_type", None, None

    entry_app_dir = entry.get("appDir")
    if not isinstance(entry_app_dir, str) or entry_app_dir.strip() != app_dir:
        return "pending_manual", "app_dir_mismatch", None, None

    entry_host = entry.get("host")
    cur_host = (socket.gethostname() or "").strip()
    if (
        not isinstance(entry_host, str)
        or not entry_host.strip()
        or not cur_host
        or entry_host.strip().lower() != cur_host.lower()
    ):
        return "pending_manual", "host_mismatch", None, None

    verified_at = entry.get("verifiedAt")
    if (
        not isinstance(verified_at, str)
        or not verified_at.strip()
        or store.parse_timestamp(verified_at) is None
    ):
        return "pending_manual", "invalid_verified_at", None, None

    ok_reset, effective_reset_at = _extract_effective_reset_at(state, channels_data, entry)
    if not ok_reset:
        return "pending_manual", "invalid_reset_at", None, None
    ok_ch_reset, ch_reset_reason = _check_channel_entry_against_reset_at(entry, effective_reset_at)
    if not ok_ch_reset:
        return "pending_manual", ch_reset_reason, None, None

    verified_cid = entry.get("verifiedConversation")
    if not store.is_valid_conversation_id(verified_cid):
        return "pending_manual", "invalid_verified_conversation", None, None

    if not _validate_expected_delta_types_field(entry.get("expectedDeltaTypes")):
        return "pending_manual", "invalid_expected_delta_types", None, None

    # Strict F6 binding validation: all M1 verification continuity fields are mandatory;
    # legacy records missing any of these fields downgrade to pending_manual.
    entry_store_root = entry.get("storeRoot")
    expected_store_root = winpath.normalize(ntpath.join(agc_env.gemini_dir(environ), app_dir))
    if (
        not isinstance(entry_store_root, str)
        or not entry_store_root.strip()
        or not winpath.is_same_path(entry_store_root, expected_store_root)
    ):
        return "pending_manual", "store_root_mismatch", None, None

    try:
        store.transcript_path_for(expected_store_root, verified_cid)
    except ValueError:
        return "pending_manual", "invalid_verified_conversation", None, None

    base_step = entry.get("baselineStepIndex")
    if not isinstance(base_step, int) or isinstance(base_step, bool) or base_step < 0:
        return "pending_manual", "invalid_baseline_step_index", None, None

    base_size = entry.get("baselineFileSize")
    if not isinstance(base_size, int) or isinstance(base_size, bool) or base_size <= 0:
        return "pending_manual", "invalid_baseline_file_size", None, None

    base_sha = entry.get("baselinePrefixSha256")
    if not store.is_valid_sha256_hex(base_sha):
        return "pending_manual", "invalid_baseline_prefix_sha256", None, None

    verified_step = entry.get("verifiedStepIndex")
    if (
        not isinstance(verified_step, int)
        or isinstance(verified_step, bool)
        or verified_step <= base_step
    ):
        return "pending_manual", "invalid_verified_step_index", None, None

    if entry.get("verification") != "baseline_delta_verified":
        return "pending_manual", "invalid_verification_mode", None, None

    if entry.get("baselineConsumed") is not True:
        return "pending_manual", "baseline_not_consumed", None, None

    expected_agy_ver = entry.get("agyVersion")
    if not isinstance(expected_agy_ver, str) or not expected_agy_ver.strip():
        return "pending_manual", "missing_agy_version", None, None

    # Live per-candidate version checks (N2: never cached across candidates)
    agy_bin = discover.discover_agy_bin(environ)
    if not agy_bin:
        return "unavailable", "agy_bin_missing", None, None

    cur_agy_ver = discover.get_agy_version(agy_bin, environ)
    if not cur_agy_ver or cur_agy_ver != expected_agy_ver:
        return "pending_manual", "agy_version_mismatch", None, None

    if app_dir == "antigravity":
        expected_ls_ver = entry.get("lsVersion")
        cur_ls_ver = discover.get_desktop_ls_version(environ)
        if (
            not isinstance(expected_ls_ver, str)
            or not expected_ls_ver.strip()
            or not cur_ls_ver
            or cur_ls_ver != expected_ls_ver
        ):
            return "pending_manual", "ls_version_mismatch", None, None

    return "acp", "ok", entry, agy_bin


def resolve_channel_eligibility(
    app_dir: str,
    store_channel: str,
    state: dict[str, Any],
    channels_data: dict[str, Any],
    environ: dict[str, str] | None = None,
    *,
    version_cache: dict[str, str | None] | None = None,  # Deprecated/ignored per N2: always read fresh
) -> tuple[str, str, dict[str, Any] | None]:
    """Compute effective channel status = explicit enabled intersect valid verification record.

    Always performs fresh live reads of agy.exe version and (for desktop) resources\\bin\\language_server.exe
    PE version with zero cross-candidate batch caching (N2).
    """
    _ = version_cache  # Explicitly never reuse batch version cache (N2)
    eff_status, eff_reason, entry, _ = _resolve_channel_eligibility_with_bin(
        app_dir,
        store_channel,
        state,
        channels_data,
        environ,
    )
    return eff_status, eff_reason, entry


def _check_record_dedup_or_cooldown(
    rec: Any,
    last_step_index: int,
    *,
    now: float,
    cooldown_sec: float,
    table_name: str = "compacted",
    key: str | None = None,
) -> tuple[bool, str]:
    if rec is None:
        return False, ""
    if key is not None:
        try:
            state_mod.validate_record_entry(key, rec, table_name=table_name)
        except state_mod.StateCorruptError:
            return True, "state_corrupt"
    elif not isinstance(rec, dict):
        return True, "state_corrupt"

    status = rec["status"]
    if status == "unresolved":
        return True, "unresolved_blocked"

    rec_step = rec["lastStepIndex"]
    max_completed = rec.get("maxCompletedStepIndex")
    if max_completed is not None and last_step_index <= max_completed:
        return True, "resolved_step_dedup" if status == "resolved" else "already_compacted"

    completed_steps = rec.get("completedSteps")
    if status in ("ok", "resolved"):
        if last_step_index <= rec_step:
            return True, "already_compacted" if status == "ok" else "resolved_step_dedup"
        if isinstance(completed_steps, list) and last_step_index in completed_steps:
            return True, "already_compacted" if status == "ok" else "resolved_step_dedup"
    elif isinstance(completed_steps, list) and last_step_index in completed_steps:
        return True, "already_compacted"

    # Non-attempted records never block first-enable compaction after strict schema validation passes.
    if table_name == "compacted" and status in ("pending_manual", "skip_cwd"):
        return False, ""

    attempted = rec["attemptedAt"]
    if not isinstance(now, (int, float)) or isinstance(now, bool) or not math.isfinite(now):
        return True, "invalid_now"
    if (float(now) - float(attempted)) < cooldown_sec:
        return True, "cooldown"
    return False, ""


def _check_key_dedup_cooldown_in_memory(
    state: dict[str, Any],
    key: str,
    last_step_index: int,
    *,
    now: float,
    cooldown_sec: float,
) -> tuple[bool, str]:
    """Pure in-memory single-key dedup & cooldown check on an already schema-validated state dict.

    Performs O(1) dictionary lookups with zero file I/O and zero full-table re-validation.
    Callers MUST have already run validate_state_schema(state) and parse_record_key(key).
    """
    for table_name in ("compacted", "dedup"):
        table = state.get(table_name)
        if table is None:
            if table_name == "compacted":
                return True, "state_corrupt"
            continue
        if not isinstance(table, dict):
            return True, "state_corrupt"
        rec = table.get(key)
        if rec is None:
            continue
        blocked, reason = _check_record_dedup_or_cooldown(
            rec,
            last_step_index,
            now=now,
            cooldown_sec=cooldown_sec,
            table_name=table_name,
            key=None,
        )
        if blocked:
            return True, reason
    return False, ""


def is_dedup_or_cooldown_blocked(
    state: dict[str, Any],
    app_dir: str,
    cid: str,
    last_step_index: int,
    *,
    now: float,
    cooldown_sec: float,
    _skip_full_validation: bool = False,
) -> tuple[bool, str]:
    """Validate full state schema via state.py's authoritative validator (unless pre-validated), then check dedup and cooldown."""
    if (
        not isinstance(last_step_index, int)
        or isinstance(last_step_index, bool)
        or last_step_index < 0
    ):
        return True, "state_corrupt"
    key = state_mod.make_compacted_key(app_dir, cid)
    if not _skip_full_validation:
        try:
            state_mod.parse_record_key(key)
            state_mod.validate_state_schema(state, mutate_defaults=False)
        except state_mod.StateCorruptError:
            return True, "state_corrupt"

    return _check_key_dedup_cooldown_in_memory(
        state,
        key,
        last_step_index,
        now=now,
        cooldown_sec=cooldown_sec,
    )


def _safe_clock_now(clock_fn: Callable[[], float], fallback: float) -> float:
    try:
        val = float(clock_fn())
    except Exception:
        return fallback
    if math.isfinite(val) and val > 0.0:
        return val
    return fallback


def _extract_expected_target_fields(
    raw_target: Any,
) -> tuple[bool, dict[str, Any]]:
    if raw_target is None:
        return True, {}
    if isinstance(raw_target, CompactionTarget):
        return True, {"_target_obj": raw_target}
    if not isinstance(raw_target, dict):
        return False, {}
    out: dict[str, Any] = {}
    for k in ("cid", "appDir", "transcriptPath", "lastStepIndex", "fileSize", "prefixSha256", "stopTs"):
        if k in raw_target:
            out[k] = raw_target[k]
    if "channel" in raw_target and "storeChannel" in raw_target:
        if raw_target["channel"] != raw_target["storeChannel"]:
            return False, {}
        out["channel"] = raw_target["channel"]
    elif "channel" in raw_target:
        out["channel"] = raw_target["channel"]
    elif "storeChannel" in raw_target:
        out["channel"] = raw_target["storeChannel"]
    return True, out


def final_send_gate(
    job: dict[str, Any],
    ctx: dict[str, Any],
    now_fn: Callable[[], float] = time.time,
) -> GateResult:
    """Single authoritative send gate enforcing strict 3-stage ordering with zero bypass flags.

    Stage 1 (Cheap structural & all-8-field target binding):
      - Single-segment cid, standard appDir/channel, storeRoot, canonical & os.path.realpath
        transcriptPath ownership, baseline field types, strict 8-field target binding
        (cid, appDir, channel, transcriptPath, lastStepIndex, fileSize, prefixSha256, stopTs)
        including symmetric presence/None checks and mandatory stop-job TTL validation.
    Stage 2 (ALL slow I/O upfront):
      - Fresh reload of state.json & channels.json from disk, resetAt verification & live
        version probes (discover_agy_bin, get_agy_version, desktop get_desktop_ls_version);
      - Archive check & read-only SQLite query (attribution, CASCADE_RUN_STATUS_IDLE, workspace cwd);
      - Transcript analysis, baseline prefix SHA-256 continuity, compactability & token threshold;
      - Optional pre_prompt_recheck hook.
    Stage 3 (LAST — strict 5-step order with Step 5 immediately in AcpClient._session_prompt_compact):
      1. Final disk state.json reload + full validate_state_schema + channelHealth / resetAt /
         non-self inFlight checks (all disk & O(N) schema validation finishes here);
      2. Fresh live disk read of plugin enablement (enabled.is_plugin_enabled — LAST file I/O
         before stdin.write);
      3. Fresh clock sample `cur_now = float(now_fn())` (never reused from before Step 1/2);
      4. Pure in-memory validation (ZERO file I/O, ZERO full-table re-validation) using Step 1's
         already-validated state & Step 3's `cur_now`: SQLite freshness (>= 2s) & idle window,
         Stop-job TTL (0 <= cur_now - stopTs <= ttl), and O(1) single-key dedup & cooldown;
      5. Immediate `stdin.write` + `flush` in AcpClient._session_prompt_compact (zero I/O,
         zero slow work, zero callbacks after Step 2).
    """
    if not isinstance(job, dict):
        return GateResult(ok=False, status="skipped", reason="invalid_job")
    if not isinstance(ctx, dict):
        return GateResult(ok=False, status="skipped", reason="invalid_ctx")

    env_raw = ctx.get("environ") if ctx.get("environ") is not None else ctx.get("env")
    env = os.environ if env_raw is None else env_raw
    plugin_root = ctx.get("plugin_root") or ctx.get("pluginRoot") or job.get("pluginRoot")
    reload_state_only = bool(ctx.get("_reload_state_disk") is True)
    writer_token = ctx.get("_writer_in_flight_token")

    def _fail_now() -> float:
        return _safe_clock_now(now_fn, 0.0)

    # =========================================================================
    # STAGE 1: Cheap structural validation & hard 8-field target binding (zero slow I/O)
    # =========================================================================
    cid_raw = job.get("cid")
    if not store.is_valid_conversation_id(cid_raw):
        return GateResult(ok=False, status="skipped", reason="invalid_cid", now=_fail_now())
    cid = cid_raw

    app_dir_raw = job.get("appDir")
    raw_sc = job.get("storeChannel")
    raw_ch = job.get("channel")
    if raw_sc is not None and raw_ch is not None and str(raw_sc) != str(raw_ch):
        return GateResult(
            ok=False,
            status="skipped",
            reason="target_binding_mismatch",
            now=_fail_now(),
            cid=cid,
        )
    store_channel = str(raw_sc if raw_sc is not None else (raw_ch if raw_ch is not None else "acp"))
    if (
        store_channel != "acp"
        or not isinstance(app_dir_raw, str)
        or app_dir_raw.strip() != app_dir_raw
        or app_dir_raw not in discover.STANDARD_APP_DIRS
    ):
        return GateResult(ok=False, status="none", reason="unsupported_store", now=_fail_now(), cid=cid)
    app_dir = app_dir_raw

    raw_expected = (
        ctx.get("expected_target") if ctx.get("expected_target") is not None else ctx.get("target")
    )
    ok_target_spec, expected_target = _extract_expected_target_fields(raw_expected)
    if not ok_target_spec:
        return GateResult(
            ok=False,
            status="skipped",
            reason="target_binding_mismatch",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
        )
    if "_target_obj" in expected_target:
        ok_tm, _ = _targets_strictly_match(expected_target["_target_obj"], job)
        if not ok_tm:
            return GateResult(
                ok=False,
                status="skipped",
                reason="target_binding_mismatch",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
            )
    elif expected_target:
        if not _dict_target_matches_job(expected_target, job):
            return GateResult(
                ok=False,
                status="skipped",
                reason="target_binding_mismatch",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
            )

    expected_store_root = winpath.normalize(ntpath.join(agc_env.gemini_dir(env), app_dir))
    raw_store_root = job.get("storeRoot")
    if raw_store_root is not None:
        if (
            not isinstance(raw_store_root, str)
            or not raw_store_root.strip()
            or not winpath.is_same_path(raw_store_root.strip(), expected_store_root)
        ):
            return GateResult(
                ok=False,
                status="skipped",
                reason="store_root_mismatch",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
            )

    baseline_step_index = job.get("lastStepIndex")
    if (
        not isinstance(baseline_step_index, int)
        or isinstance(baseline_step_index, bool)
        or baseline_step_index < 0
    ):
        return GateResult(
            ok=False,
            status="skipped",
            reason="invalid_last_step_index",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
        )

    baseline_file_size = job.get("fileSize")
    if (
        not isinstance(baseline_file_size, int)
        or isinstance(baseline_file_size, bool)
        or baseline_file_size <= 0
    ):
        return GateResult(
            ok=False,
            status="skipped",
            reason="invalid_file_size",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
        )

    prefix_sha = job.get("prefixSha256")
    if not store.is_valid_sha256_hex(prefix_sha):
        return GateResult(
            ok=False,
            status="skipped",
            reason="invalid_prefix_sha256",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
        )
    prefix_sha_norm = prefix_sha.strip().lower()

    tx_raw = job.get("transcriptPath")
    if not isinstance(tx_raw, str) or not tx_raw.strip():
        return GateResult(
            ok=False,
            status="skipped",
            reason="missing_transcript_path",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    tx_path_in = tx_raw.strip()
    ok_tx, tx_reason = store.is_transcript_within_store(expected_store_root, cid, tx_path_in)
    if not ok_tx:
        return GateResult(
            ok=False,
            status="skipped",
            reason=tx_reason,
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    c_root, c_app, c_ch = discover.classify_transcript_store(tx_path_in, env)
    if c_ch != "acp" or c_app != app_dir or not c_root or not winpath.is_same_path(c_root, expected_store_root):
        return GateResult(
            ok=False,
            status="skipped",
            reason="store_classification_mismatch",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    canonical_tx = store.transcript_path_for(expected_store_root, cid)
    if "_target_obj" in expected_target:
        et_tx = expected_target["_target_obj"].transcript_path
        if not isinstance(et_tx, str) or not et_tx.strip() or not winpath.is_same_path(et_tx.strip(), canonical_tx):
            return GateResult(
                ok=False,
                status="skipped",
                reason="target_binding_mismatch",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
    elif "transcriptPath" in expected_target:
        et_tx = expected_target["transcriptPath"]
        if not isinstance(et_tx, str) or not et_tx.strip() or not winpath.is_same_path(et_tx.strip(), canonical_tx):
            return GateResult(
                ok=False,
                status="skipped",
                reason="target_binding_mismatch",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    ctx_state = ctx.get("state")
    if ctx_state is not None and not reload_state_only:
        if not isinstance(ctx_state, dict):
            return GateResult(
                ok=False,
                status="skipped",
                reason="state_corrupt",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        try:
            state_mod.validate_state_schema(ctx_state, mutate_defaults=False)
        except state_mod.StateCorruptError:
            handle_state_corrupt(env)
            return GateResult(
                ok=False,
                status="skipped",
                reason="state_corrupt",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    has_any_stop_ts = (
        ("stopTs" in job and job.get("stopTs") is not None)
        or (isinstance(raw_expected, CompactionTarget) and raw_expected.stop_ts is not None)
        or (isinstance(raw_expected, dict) and raw_expected.get("stopTs") is not None)
    )
    raw_mode = ctx.get("mode")
    mode = str(raw_mode) if raw_mode else ("stop_job" if has_any_stop_ts else "idle_scan")
    require_ttl = (mode == "stop_job") or has_any_stop_ts or bool(ctx.get("require_ttl") is True)
    stop_ts_f: float | None = None
    if require_ttl:
        stop_ts = job.get("stopTs")
        if not isinstance(stop_ts, (int, float)) or isinstance(stop_ts, bool):
            return GateResult(
                ok=False,
                status="skipped",
                reason="invalid_stop_ts",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        stop_ts_f = float(stop_ts)
        if not math.isfinite(stop_ts_f) or stop_ts_f <= 0.0:
            return GateResult(
                ok=False,
                status="skipped",
                reason="invalid_stop_ts",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    # =========================================================================
    # STAGE 2: ALL slow I/O upfront (disk state + channel record + resetAt + live version
    #          probes, archive, SQLite read-only query, transcript + SHA-256, cwd)
    # =========================================================================
    try:
        disk_state_s2 = state_mod.load_state(env)
    except state_mod.StateCorruptError:
        handle_state_corrupt(env)
        return GateResult(
            ok=False,
            status="skipped",
            reason="state_corrupt",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    try:
        channels_data = state_mod.load_channels(env)
    except state_mod.ChannelsCorruptError:
        return GateResult(
            ok=False,
            status="skipped",
            reason="channels_corrupt",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    eff_status, eff_reason, ch_entry, agy_bin = _resolve_channel_eligibility_with_bin(
        app_dir,
        store_channel,
        disk_state_s2,
        channels_data,
        env,
    )
    if eff_status == "acp" and isinstance(ctx_state, dict) and not reload_state_only:
        ctx_acp = ctx_state.get("channelHealth", {}).get("acp", {})
        if isinstance(ctx_acp, dict) and ctx_acp.get("disabled") is True:
            eff_status = "disabled"
            eff_reason = sanitize_error_reason(ctx_acp.get("reason") or "channel_disabled") or "channel_disabled"
            ch_entry = None
            agy_bin = None
    if eff_status != "acp" or ch_entry is None or not agy_bin:
        # Never persist pending_manual if plugin itself is disabled in config.json / env
        if eff_status == "pending_manual":
            ok_en_early, en_reason_early = enabled.is_plugin_enabled(
                plugin_root=plugin_root,
                environ=env,
            )
            if not ok_en_early:
                return GateResult(
                    ok=False,
                    status="skipped",
                    reason=f"disabled:{en_reason_early}",
                    now=_fail_now(),
                    cid=cid,
                    app_dir=app_dir,
                    store_root=expected_store_root,
                    transcript_path=canonical_tx,
                    baseline_step_index=baseline_step_index,
                    baseline_file_size=baseline_file_size,
                    baseline_prefix_sha256=prefix_sha_norm,
                )
        return GateResult(
            ok=False,
            status=eff_status,
            reason=eff_reason,
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    archived = store.is_archived(expected_store_root, cid, environ=env)
    if archived is not False:
        return GateResult(
            ok=False,
            status="skipped",
            reason="archived_or_unreadable",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    db_path = str(
        ctx.get("db_path")
        or ctx.get("dbPath")
        or ntpath.join(expected_store_root, "conversation_summaries.db")
    )
    row = store.get_conversation_row(
        db_path,
        app_dir,
        expected_store_root,
        cid,
        channel=store_channel,
        timeout=2.0,
        environ=env,
    )
    if row is None or row.last_modified_ts is None:
        return GateResult(
            ok=False,
            status="skipped",
            reason="row_not_idle",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    row_last_modified_ts = float(row.last_modified_ts)
    fresh_row_uris = row.workspace_uris

    analysis = store.analyze_transcript(canonical_tx)
    if not analysis.compactable:
        return GateResult(
            ok=False,
            status="skipped",
            reason=f"not_compactable:{analysis.reason}",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    if analysis.last_step_index != baseline_step_index or analysis.file_size != baseline_file_size:
        return GateResult(
            ok=False,
            status="skipped",
            reason="transcript_drifted",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    ok_match, match_reason = store.verify_job_matches_transcript(
        canonical_tx,
        last_step_index=baseline_step_index,
        file_size=baseline_file_size,
        prefix_sha256=prefix_sha_norm,
    )
    if not ok_match:
        return GateResult(
            ok=False,
            status="skipped",
            reason=f"baseline_mismatch:{match_reason}",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    if mode == "stop_job":
        imm_tokens = agc_env.int_env("AGC_IMMEDIATE_TOKENS", agc_env.DEFAULT_IMMEDIATE_TOKENS, env)
        if imm_tokens <= 0 or analysis.tokens < imm_tokens:
            return GateResult(
                ok=False,
                status="skipped",
                reason="below_immediate_threshold",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
    elif mode == "idle_scan":
        idle_tokens = agc_env.int_env("AGC_IDLE_TOKENS", agc_env.DEFAULT_IDLE_TOKENS, env)
        if idle_tokens <= 0 or analysis.tokens < idle_tokens:
            return GateResult(
                ok=False,
                status="skipped",
                reason="below_idle_threshold",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
    else:
        min_tokens = ctx.get("min_tokens")
        if isinstance(min_tokens, int) and not isinstance(min_tokens, bool) and min_tokens > 0:
            if analysis.tokens < min_tokens:
                return GateResult(
                    ok=False,
                    status="skipped",
                    reason="below_threshold",
                    now=_fail_now(),
                    cid=cid,
                    app_dir=app_dir,
                    store_root=expected_store_root,
                    transcript_path=canonical_tx,
                    tokens=analysis.tokens,
                    baseline_step_index=baseline_step_index,
                    baseline_file_size=baseline_file_size,
                    baseline_prefix_sha256=prefix_sha_norm,
                )

    bound_cwd = str(job.get("cwd") or "").strip()
    fresh_cwd = uri.first_workspace_path(fresh_row_uris or "")
    if not fresh_cwd or not os.path.isdir(fresh_cwd):
        ok_en_cwd, en_reason_cwd = enabled.is_plugin_enabled(
            plugin_root=plugin_root,
            environ=env,
        )
        if not ok_en_cwd:
            return GateResult(
                ok=False,
                status="skipped",
                reason=f"disabled:{en_reason_cwd}",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        return GateResult(
            ok=False,
            status="skip_cwd",
            reason="invalid_or_missing_workspace_cwd",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    if bound_cwd and not winpath.is_same_path(fresh_cwd, bound_cwd):
        return GateResult(
            ok=False,
            status="skipped",
            reason="workspace_cwd_changed",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    resolved_cwd = fresh_cwd

    extra_recheck = ctx.get("pre_prompt_recheck")
    if callable(extra_recheck):
        try:
            ok_extra, extra_reason = extra_recheck()
        except Exception:
            ok_extra, extra_reason = False, "recheck_exception"
        if not ok_extra:
            return GateResult(
                ok=False,
                status="skipped",
                reason=f"pre_prompt_recheck:{extra_reason}",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    # =========================================================================
    # STAGE 3: Strict 5-step ordering immediately before stdin.write
    #   Step 1: Final disk state.json reload + full validate_state_schema +
    #           channelHealth / non-self inFlight / resetAt checks (all disk I/O
    #           and O(N) schema validation MUST finish here!)
    #   Step 2: Live config.json read via enabled.is_plugin_enabled
    #           (STRICTLY THE LAST FILE I/O BEFORE stdin.write!)
    #   Step 3: Fresh clock sample `cur_now = float(now_fn())`
    #   Step 4: Pure in-memory O(1) validation using Step 1 state & Step 3 cur_now:
    #           SQLite freshness (>= 2s) & idle window, Stop-job TTL, and
    #           single-key dedup & cooldown (ZERO file I/O, ZERO full-table re-validation!)
    #   Step 5: Immediate stdin.write + flush in AcpClient._session_prompt_compact
    # =========================================================================

    # Step 1: Reload disk state.json, run full schema validation, and check
    # channelHealth / active inFlight (excluding only our own writer token) / resetAt.
    try:
        disk_state_s3 = state_mod.load_state(env)
        state_mod.validate_state_schema(disk_state_s3, mutate_defaults=False)
    except state_mod.StateCorruptError:
        handle_state_corrupt(env)
        return GateResult(
            ok=False,
            status="skipped",
            reason="state_corrupt",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    if isinstance(ctx_state, dict) and not reload_state_only:
        try:
            state_mod.validate_state_schema(ctx_state, mutate_defaults=False)
        except state_mod.StateCorruptError:
            handle_state_corrupt(env)
            return GateResult(
                ok=False,
                status="skipped",
                reason="state_corrupt",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    s3_acp = disk_state_s3.get("channelHealth", {}).get("acp", {})
    if not isinstance(s3_acp, dict) or not isinstance(s3_acp.get("disabled"), bool):
        handle_state_corrupt(env)
        return GateResult(
            ok=False,
            status="disabled",
            reason="channel_health_corrupt",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    if s3_acp["disabled"] is True:
        safe_s3_reason = sanitize_error_reason(s3_acp.get("reason") or "channel_disabled")
        return GateResult(
            ok=False,
            status="disabled",
            reason=safe_s3_reason or "channel_disabled",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    s3_inf = disk_state_s3.get("inFlight")
    if s3_inf is not None:
        if not _in_flight_matches_token(
            s3_inf, writer_token, "prompt_sent", _ACTIVE_PROMPT_SENT_TOKENS
        ):
            return GateResult(
                ok=False,
                status="skipped",
                reason="in_flight_active",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    ok_rst_s3, eff_rst_s3 = _extract_effective_reset_at(disk_state_s3, channels_data, ch_entry)
    if not ok_rst_s3:
        ok_en_rst, en_reason_rst = enabled.is_plugin_enabled(plugin_root=plugin_root, environ=env)
        if not ok_en_rst:
            return GateResult(
                ok=False,
                status="skipped",
                reason=f"disabled:{en_reason_rst}",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        return GateResult(
            ok=False,
            status="pending_manual",
            reason="invalid_reset_at",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    ok_ch_rst_s3, ch_rst_reason_s3 = _check_channel_entry_against_reset_at(ch_entry, eff_rst_s3)
    if not ok_ch_rst_s3:
        ok_en_rst, en_reason_rst = enabled.is_plugin_enabled(plugin_root=plugin_root, environ=env)
        if not ok_en_rst:
            return GateResult(
                ok=False,
                status="skipped",
                reason=f"disabled:{en_reason_rst}",
                now=_fail_now(),
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        return GateResult(
            ok=False,
            status="pending_manual",
            reason=ch_rst_reason_s3,
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    record_key = state_mod.make_compacted_key(app_dir, cid)
    try:
        state_mod.parse_record_key(record_key)
    except state_mod.StateCorruptError:
        handle_state_corrupt(env)
        return GateResult(
            ok=False,
            status="skipped",
            reason="state_corrupt",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    # Pre-read env thresholds (pure in-memory) before Step 2 so Step 4 is minimal arithmetic.
    min_idle_stop = ctx.get("min_idle_sec") if mode == "stop_job" else None
    idle_min_sec = (
        float_env("AGC_IDLE_MIN_SEC", agc_env.DEFAULT_IDLE_MIN_SEC, env)
        if mode == "idle_scan"
        else 0.0
    )
    idle_max_sec = (
        float_env("AGC_IDLE_MAX_SEC", agc_env.DEFAULT_IDLE_MAX_SEC, env)
        if mode == "idle_scan"
        else 0.0
    )
    job_ttl_sec = (
        float_env("AGC_JOB_TTL_SEC", agc_env.DEFAULT_JOB_TTL_SEC, env)
        if (require_ttl and stop_ts_f is not None)
        else 0.0
    )
    cooldown_sec = float_env("AGC_COOLDOWN_SEC", agc_env.DEFAULT_COOLDOWN_SEC, env)

    # Step 2: Re-read plugin enablement live from disk config.json (LAST file I/O before stdin.write!)
    ok_en, en_reason = enabled.is_plugin_enabled(plugin_root=plugin_root, environ=env)
    if not ok_en:
        return GateResult(
            ok=False,
            status="skipped",
            reason=f"disabled:{en_reason}",
            now=_fail_now(),
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    # Step 3: Sample fresh timestamp `cur_now` strictly AFTER all disk I/O & enabled check.
    try:
        cur_now = float(now_fn())
    except Exception:
        return GateResult(
            ok=False,
            status="skipped",
            reason="invalid_now",
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )
    if not math.isfinite(cur_now) or cur_now <= 0.0:
        return GateResult(
            ok=False,
            status="skipped",
            reason="invalid_now",
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    # Step 4: Pure in-memory validation (ZERO file I/O, ZERO full-table re-validation)
    fresh_idle = cur_now - row_last_modified_ts
    if fresh_idle < MIN_SQLITE_IDLE_SEC:
        return GateResult(
            ok=False,
            status="skipped",
            reason="sqlite_too_fresh",
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    if mode == "stop_job":
        if min_idle_stop is not None and fresh_idle < float(min_idle_stop):
            return GateResult(
                ok=False,
                status="skipped",
                reason="fallback_idle_too_short",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
    elif mode == "idle_scan":
        if fresh_idle < idle_min_sec or (idle_max_sec > 0 and fresh_idle > idle_max_sec):
            return GateResult(
                ok=False,
                status="skipped",
                reason="idle_window_mismatch",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    if require_ttl and stop_ts_f is not None:
        if stop_ts_f > cur_now:
            return GateResult(
                ok=False,
                status="skipped",
                reason="future_stop_ts",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        if not math.isfinite(job_ttl_sec) or job_ttl_sec <= 0.0 or (cur_now - stop_ts_f) > job_ttl_sec:
            return GateResult(
                ok=False,
                status="skipped",
                reason="job_ttl_expired",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                cwd=resolved_cwd,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )

    blocked, block_reason = _check_key_dedup_cooldown_in_memory(
        disk_state_s3,
        record_key,
        baseline_step_index,
        now=cur_now,
        cooldown_sec=cooldown_sec,
    )
    if not blocked and isinstance(ctx_state, dict) and not reload_state_only:
        blocked, block_reason = _check_key_dedup_cooldown_in_memory(
            ctx_state,
            record_key,
            baseline_step_index,
            now=cur_now,
            cooldown_sec=cooldown_sec,
        )
    if blocked:
        return GateResult(
            ok=False,
            status="skipped",
            reason=block_reason,
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            cwd=resolved_cwd,
            tokens=analysis.tokens,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=prefix_sha_norm,
        )

    return GateResult(
        ok=True,
        status="ok",
        reason="ok",
        now=cur_now,
        cid=cid,
        app_dir=app_dir,
        store_root=expected_store_root,
        transcript_path=canonical_tx,
        cwd=resolved_cwd,
        tokens=analysis.tokens,
        baseline_step_index=baseline_step_index,
        baseline_file_size=baseline_file_size,
        baseline_prefix_sha256=prefix_sha_norm,
        agy_bin=agy_bin,
        channel_entry=ch_entry,
    )


def _record_pre_prompt_failure(
    state: dict[str, Any],
    key: str,
    baseline_step_index: int,
    tokens: int,
    reason: str,
    now: float,
    environ: dict[str, str] | None,
) -> TransactionResult:
    app_dir, cid = state_mod.parse_record_key(key)
    safe_reason = sanitize_error_reason(reason)
    if not safe_reason:
        safe_reason = "acp_error"
    detail = safe_reason if safe_reason.startswith("pre_prompt:") else f"pre_prompt:{safe_reason}"

    state["inFlight"] = None
    acp_health = state["channelHealth"]["acp"]
    acp_health["consecutiveErrors"] = int(acp_health.get("consecutiveErrors", 0)) + 1
    if acp_health["consecutiveErrors"] >= MAX_CONSECUTIVE_PRE_PROMPT_ERRORS:
        acp_health["disabled"] = True
        acp_health["reason"] = "consecutive_pre_prompt_errors"
    state_mod.set_compacted_record(
        state,
        key,
        {
            "cid": cid,
            "appDir": app_dir,
            "channel": "acp",
            "status": "error",
            "lastStepIndex": baseline_step_index,
            "attemptedAt": now,
            "tokensBefore": tokens,
            "detail": detail,
        },
    )
    try:
        state_mod.save_state(state, environ)
    except OSError:
        agc_log.get_logger("compact.channels", environ).error(
            "Failed to persist pre_prompt failure state for %s (%s)", key, detail
        )
    return TransactionResult(status="error", reason=detail)


def _record_prompt_sent_failure(
    state: dict[str, Any],
    key: str,
    baseline_step_index: int,
    tokens: int,
    reason: str,
    now: float,
    environ: dict[str, str] | None,
    rejected: list[str] | None = None,
) -> TransactionResult:
    app_dir, cid = state_mod.parse_record_key(key)
    safe_reason = sanitize_error_reason(reason)
    if not safe_reason:
        safe_reason = "acp_error"
    detail = safe_reason if safe_reason.startswith("prompt_sent:") else f"prompt_sent:{safe_reason}"

    state["inFlight"] = None
    acp_health = state["channelHealth"]["acp"]
    acp_health["disabled"] = True
    acp_health["reason"] = sanitize_error_reason(f"unresolved:{detail}")
    state_mod.set_compacted_record(
        state,
        key,
        {
            "cid": cid,
            "appDir": app_dir,
            "channel": "acp",
            "status": "unresolved",
            "lastStepIndex": baseline_step_index,
            "attemptedAt": now,
            "tokensBefore": tokens,
            "detail": detail,
        },
    )
    try:
        state_mod.save_state(state, environ)
    except OSError:
        agc_log.get_logger("compact.channels", environ).error(
            "Failed to persist unresolved state for %s (%s)", key, detail
        )
    return TransactionResult(
        status="unresolved",
        reason=detail,
        rejected_server_requests=list(rejected or []),
    )


def _fast_pre_persist_check(
    job: dict[str, Any],
    ctx: dict[str, Any],
    now_fn: Callable[[], float],
) -> GateResult:
    """Fast zero-subprocess pre-check after session/load and before persisting inFlight.phase='prompt_sent'.

    The full 3-stage final_send_gate() (with live agy/LS version probes in Stage 2 and fresh
    enabled + fresh now + freshness + TTL + disk state/dedup/cooldown in Stage 3) ALWAYS runs
    inside AcpClient._session_prompt_compact() after persist(phase='prompt_sent') returns and
    before any byte is written to stdin.
    """
    env_raw = ctx.get("environ") if ctx.get("environ") is not None else ctx.get("env")
    env = os.environ if env_raw is None else env_raw

    cid = str(job.get("cid") or "")
    app_dir = str(job.get("appDir") or "")
    store_root = str(job.get("storeRoot") or "")
    tx_path = str(job.get("transcriptPath") or "")
    base_step = int(job.get("lastStepIndex", -1))
    base_size = int(job.get("fileSize", 0))
    base_sha = str(job.get("prefixSha256") or "").lower()

    pre_delta = store.read_steps_after(
        tx_path,
        base_step,
        base_size,
        baseline_prefix_sha256=base_sha,
    )
    if not pre_delta.ok or pre_delta.steps or pre_delta.file_size != base_size:
        return GateResult(
            ok=False,
            status="skipped",
            reason="pre_prompt_transcript_changed",
            now=_safe_clock_now(now_fn, 0.0),
        )

    extra_recheck = ctx.get("pre_prompt_recheck")
    if callable(extra_recheck):
        try:
            ok_extra, extra_reason = extra_recheck()
        except Exception:
            ok_extra, extra_reason = False, "recheck_exception"
        if not ok_extra:
            return GateResult(
                ok=False,
                status="skipped",
                reason=f"pre_prompt_recheck:{extra_reason}",
                now=_safe_clock_now(now_fn, 0.0),
            )

    plugin_root = ctx.get("plugin_root") or ctx.get("pluginRoot") or job.get("pluginRoot")
    ok_en, en_reason = enabled.is_plugin_enabled(plugin_root=plugin_root, environ=env)
    if not ok_en:
        return GateResult(
            ok=False,
            status="skipped",
            reason=f"disabled:{en_reason}",
            now=_safe_clock_now(now_fn, 0.0),
        )

    try:
        cur_now = float(now_fn())
    except Exception:
        return GateResult(ok=False, status="skipped", reason="invalid_now")
    if not math.isfinite(cur_now) or cur_now <= 0.0:
        return GateResult(ok=False, status="skipped", reason="invalid_now")

    mode = str(ctx.get("mode") or ("stop_job" if job.get("stopTs") is not None else "idle_scan"))
    require_ttl = (mode == "stop_job") or ("stopTs" in job and job.get("stopTs") is not None)
    if require_ttl:
        stop_ts = job.get("stopTs")
        if (
            not isinstance(stop_ts, (int, float))
            or isinstance(stop_ts, bool)
            or not math.isfinite(float(stop_ts))
            or float(stop_ts) <= 0.0
            or float(stop_ts) > cur_now
        ):
            return GateResult(ok=False, status="skipped", reason="invalid_stop_ts", now=cur_now)
        job_ttl_sec = float_env("AGC_JOB_TTL_SEC", agc_env.DEFAULT_JOB_TTL_SEC, env)
        if not math.isfinite(job_ttl_sec) or job_ttl_sec <= 0.0 or (cur_now - float(stop_ts)) > job_ttl_sec:
            return GateResult(ok=False, status="skipped", reason="job_ttl_expired", now=cur_now)

    return GateResult(
        ok=True,
        status="ok",
        reason="ok",
        now=cur_now,
        cid=cid,
        app_dir=app_dir,
        store_root=store_root,
        transcript_path=tx_path,
        baseline_step_index=base_step,
        baseline_file_size=base_size,
        baseline_prefix_sha256=base_sha,
    )


def _rollback_provably_unsent(
    *,
    state: dict[str, Any],
    key: str,
    baseline_step_index: int,
    tokens: int,
    gate_res: GateResult,
    persist: Callable[..., None],
    env: Any,
    logger: Any,
) -> TransactionResult:
    """Cleanly roll back inFlight=None after provably-unsent final_send_gate abort (0 bytes written to stdin)."""
    state["inFlight"] = None
    if gate_res.status == "pending_manual":
        app_dir, cid = state_mod.parse_record_key(key)
        state_mod.set_compacted_record(
            state,
            key,
            {
                "cid": cid,
                "appDir": app_dir,
                "channel": "acp",
                "status": "pending_manual",
                "lastStepIndex": baseline_step_index,
                "attemptedAt": gate_res.now if gate_res.now > 0.0 else time.time(),
                "tokensBefore": tokens,
                "detail": gate_res.reason,
            },
        )
    try:
        persist(state, env)
    except OSError:
        logger.error("Failed to persist clean rollback of inFlight for %s (%s)", key, gate_res.reason)

    if gate_res.status == "pending_manual":
        logger.info("Aborted %s before stdin write: channel pending_manual (%s)", key, gate_res.reason)
        return TransactionResult(status="pending_manual", reason=gate_res.reason)
    logger.info("Aborted %s before stdin write via final_send_gate (%s)", key, gate_res.reason)
    return TransactionResult(status="skipped", reason=f"final_send_gate:{gate_res.reason}")


def _resolve_bound_target(
    *,
    target: CompactionTarget | None,
    app_dir: str | None,
    store_channel: str | None,
    cid: str | None,
    cwd: str | None,
    transcript_path: str | None,
    baseline_step_index: int | None,
    baseline_file_size: int | None,
    baseline_prefix_sha256: str | None,
    tokens: int | None,
    gate_job: dict[str, Any] | None,
    gate_ctx: dict[str, Any] | None,
    env: Any,
) -> tuple[bool, str, CompactionTarget | None]:
    """Bind gate job and send execution to a single CompactionTarget; hard-cancel on any 8-field mismatch."""
    if target is not None:
        if not isinstance(target, CompactionTarget):
            return False, "invalid_target", None
        if cid is not None and cid != target.cid:
            return False, "target_binding_mismatch", None
        if app_dir is not None and app_dir != target.app_dir:
            return False, "target_binding_mismatch", None
        if store_channel is not None and store_channel != target.channel:
            return False, "target_binding_mismatch", None
        if transcript_path is not None:
            if not isinstance(transcript_path, str) or not winpath.is_same_path(
                transcript_path.strip(), target.transcript_path
            ):
                return False, "target_binding_mismatch", None
        if baseline_step_index is not None and (
            isinstance(baseline_step_index, bool) or baseline_step_index != target.baseline_step_index
        ):
            return False, "target_binding_mismatch", None
        if baseline_file_size is not None and (
            isinstance(baseline_file_size, bool) or baseline_file_size != target.baseline_file_size
        ):
            return False, "target_binding_mismatch", None
        if baseline_prefix_sha256 is not None:
            if (
                not isinstance(baseline_prefix_sha256, str)
                or baseline_prefix_sha256.strip().lower() != target.baseline_prefix_sha256.strip().lower()
            ):
                return False, "target_binding_mismatch", None

        if gate_job is not None:
            if not isinstance(gate_job, dict):
                return False, "invalid_job", None
            ok_tm, tm_reason = _targets_strictly_match(target, gate_job)
            if not ok_tm:
                return False, tm_reason, None

        if isinstance(gate_ctx, dict):
            ctx_exp = (
                gate_ctx.get("expected_target")
                if gate_ctx.get("expected_target") is not None
                else gate_ctx.get("target")
            )
            if isinstance(ctx_exp, CompactionTarget):
                ok_cm, cm_reason = _targets_strictly_match(ctx_exp, target.to_gate_job())
                if not ok_cm:
                    return False, cm_reason, None
            elif isinstance(ctx_exp, dict):
                if not _dict_target_matches_job(ctx_exp, target.to_gate_job()):
                    return False, "target_binding_mismatch", None
            elif ctx_exp is not None:
                return False, "target_binding_mismatch", None
            if gate_ctx.get("mode") == "stop_job" and target.stop_ts is None:
                return False, "invalid_stop_ts", None

        return True, "ok", target

    if (
        cid is None
        or app_dir is None
        or store_channel is None
        or cwd is None
        or transcript_path is None
        or baseline_step_index is None
        or baseline_file_size is None
        or tokens is None
    ):
        return False, "missing_target_fields", None

    resolved_prefix_sha: str | None = (
        str(baseline_prefix_sha256).strip().lower() if baseline_prefix_sha256 is not None else None
    )
    if (
        resolved_prefix_sha is None
        and store.is_valid_conversation_id(cid)
        and isinstance(baseline_file_size, int)
        and not isinstance(baseline_file_size, bool)
        and baseline_file_size > 0
        and isinstance(transcript_path, str)
        and os.path.isfile(transcript_path)
    ):
        resolved_prefix_sha = store.compute_file_prefix_sha256(transcript_path, baseline_file_size)

    stop_ts_val: float | None = None
    plugin_root_val = ""
    store_root_val = (
        winpath.normalize(ntpath.join(agc_env.gemini_dir(env), app_dir))
        if isinstance(app_dir, str) and app_dir in discover.STANDARD_APP_DIRS
        else ""
    )

    if gate_job is not None:
        if not isinstance(gate_job, dict):
            return False, "invalid_job", None
        if "cid" in gate_job and gate_job["cid"] != cid:
            return False, "target_binding_mismatch", None
        if "appDir" in gate_job and gate_job["appDir"] != app_dir:
            return False, "target_binding_mismatch", None
        if "storeChannel" in gate_job and gate_job["storeChannel"] is not None and gate_job["storeChannel"] != store_channel:
            return False, "target_binding_mismatch", None
        if "channel" in gate_job and gate_job["channel"] is not None and gate_job["channel"] != store_channel:
            return False, "target_binding_mismatch", None
        if "transcriptPath" in gate_job and gate_job["transcriptPath"] is not None:
            if not isinstance(gate_job["transcriptPath"], str) or not winpath.is_same_path(
                gate_job["transcriptPath"].strip(), transcript_path
            ):
                return False, "target_binding_mismatch", None
        if "lastStepIndex" in gate_job and (
            isinstance(gate_job["lastStepIndex"], bool) or gate_job["lastStepIndex"] != baseline_step_index
        ):
            return False, "target_binding_mismatch", None
        if "fileSize" in gate_job and (
            isinstance(gate_job["fileSize"], bool) or gate_job["fileSize"] != baseline_file_size
        ):
            return False, "target_binding_mismatch", None
        if "prefixSha256" in gate_job:
            gj_sha_raw = gate_job["prefixSha256"]
            if not isinstance(gj_sha_raw, str) or not gj_sha_raw.strip():
                return False, "target_binding_mismatch", None
            gj_sha = gj_sha_raw.strip().lower()
            if resolved_prefix_sha is not None and gj_sha != resolved_prefix_sha:
                return False, "target_binding_mismatch", None
            resolved_prefix_sha = gj_sha
        if isinstance(gate_job.get("storeRoot"), str) and gate_job["storeRoot"].strip():
            store_root_val = gate_job["storeRoot"].strip()
        if isinstance(gate_job.get("pluginRoot"), str) and gate_job["pluginRoot"].strip():
            plugin_root_val = gate_job["pluginRoot"].strip()
        if "stopTs" in gate_job and gate_job["stopTs"] is not None:
            stop_ts_val = gate_job["stopTs"]

    if not plugin_root_val and isinstance(gate_ctx, dict):
        pr_ctx = gate_ctx.get("plugin_root") or gate_ctx.get("pluginRoot")
        if isinstance(pr_ctx, str) and pr_ctx.strip():
            plugin_root_val = pr_ctx.strip()

    bound = CompactionTarget(
        cid=cid,
        app_dir=app_dir,
        channel=store_channel,
        store_root=store_root_val,
        transcript_path=transcript_path,
        cwd=cwd,
        baseline_step_index=baseline_step_index,
        baseline_file_size=baseline_file_size,
        baseline_prefix_sha256=resolved_prefix_sha or "",
        tokens=tokens,
        plugin_root=plugin_root_val,
        stop_ts=stop_ts_val,
    )
    if isinstance(gate_job, dict):
        ok_tm, tm_reason = _targets_strictly_match(bound, gate_job)
        if not ok_tm:
            return False, tm_reason, None
    if isinstance(gate_ctx, dict):
        ctx_exp = (
            gate_ctx.get("expected_target")
            if gate_ctx.get("expected_target") is not None
            else gate_ctx.get("target")
        )
        if isinstance(ctx_exp, CompactionTarget):
            ok_cm, cm_reason = _targets_strictly_match(ctx_exp, bound.to_gate_job())
            if not ok_cm:
                return False, cm_reason, None
        elif isinstance(ctx_exp, dict):
            if not _dict_target_matches_job(ctx_exp, bound.to_gate_job()):
                return False, "target_binding_mismatch", None
        elif ctx_exp is not None:
            return False, "target_binding_mismatch", None
        if gate_ctx.get("mode") == "stop_job" and bound.stop_ts is None:
            return False, "invalid_stop_ts", None

    return True, "ok", bound


def _execute_compaction_transaction(
    *,
    state: dict[str, Any] | None = None,
    target: CompactionTarget | None = None,
    channels_data: dict[str, Any] | None = None,  # Deprecated/ignored per R3B/R4A: always reload from disk
    app_dir: str | None = None,
    store_channel: str | None = None,
    cid: str | None = None,
    cwd: str | None = None,
    transcript_path: str | None = None,
    baseline_step_index: int | None = None,
    baseline_file_size: int | None = None,
    tokens: int | None = None,
    environ: dict[str, str] | None = None,
    now: float | None = None,
    now_fn: Callable[[], float] | None = None,
    version_cache: dict[str, str | None] | None = None,  # Deprecated/ignored per N2
    save_state_fn: Callable[..., None] | None = None,
    baseline_prefix_sha256: str | None = None,
    pre_prompt_recheck: Callable[[], tuple[bool, str]] | None = None,
    gate_job: dict[str, Any] | None = None,
    gate_ctx: dict[str, Any] | None = None,
) -> TransactionResult:
    """Private at-most-once compaction transaction (internal to worker.run_job & scan.run_scan).

    Acquires reentrant GlobalLock, reloads state.json & channels.json strictly from disk, runs
    unified stale inFlight recovery, enforces 8-field CompactionTarget binding, and delegates
    prompt_sent persistence + final_send_gate + stdin.write to AcpClient._session_prompt_compact().
    """
    _ = version_cache  # Explicitly never reuse batch version cache (N2)
    _ = channels_data  # Explicitly never trust stale in-memory channels_data (R3B/R4A)
    env = os.environ if environ is None else environ
    if now_fn is not None:
        clock_fn: Callable[[], float] = now_fn
    elif now is not None:
        _fixed_now = float(now)
        clock_fn = lambda: _fixed_now  # noqa: E731
    else:
        clock_fn = time.time

    logger = agc_log.get_logger("compact.channels", env)
    persist = save_state_fn or state_mod.save_state

    with lock_mod.GlobalLock(environ=env) as fl:
        if not fl.acquired:
            return TransactionResult(status="skipped", reason="global_lock_busy")

        # Always reload authoritative state.json from disk and recover any stale inFlight FIRST.
        start_ts = _safe_clock_now(clock_fn, time.time())
        try:
            disk_state = state_mod.load_state(env)
        except state_mod.StateCorruptError:
            handle_state_corrupt(env)
            return TransactionResult(status="skipped", reason="state_corrupt")

        if disk_state.get("inFlight") is not None:
            stale_phase = (
                disk_state["inFlight"].get("phase")
                if isinstance(disk_state["inFlight"], dict)
                else None
            )
            try:
                recover_stale_in_flight(disk_state, env, now=start_ts)
            except state_mod.StateCorruptError:
                handle_state_corrupt(env)
                return TransactionResult(status="skipped", reason="state_corrupt")
            _sync_caller_state(state, disk_state)
            if (
                stale_phase == "prompt_sent"
                or disk_state.get("channelHealth", {}).get("acp", {}).get("disabled") is True
            ):
                safe_r = sanitize_error_reason(
                    disk_state.get("channelHealth", {}).get("acp", {}).get("reason")
                    or "unresolved:stale_in_flight:prompt_sent"
                )
                return TransactionResult(
                    status="disabled",
                    reason=safe_r or "unresolved:stale_in_flight:prompt_sent",
                )
            return TransactionResult(status="skipped", reason="stale_in_flight_recovered")

        ok_bind, bind_reason, bound_target = _resolve_bound_target(
            target=target,
            app_dir=app_dir,
            store_channel=store_channel,
            cid=cid,
            cwd=cwd,
            transcript_path=transcript_path,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
            baseline_prefix_sha256=baseline_prefix_sha256,
            tokens=tokens,
            gate_job=gate_job,
            gate_ctx=gate_ctx,
            env=env,
        )
        if not ok_bind or bound_target is None:
            _sync_caller_state(state, disk_state)
            return TransactionResult(status="skipped", reason=bind_reason)

        key = state_mod.make_compacted_key(bound_target.app_dir, bound_target.cid)
        g_job = bound_target.to_gate_job()

        g_ctx: dict[str, Any] = dict(gate_ctx) if isinstance(gate_ctx, dict) else {}
        g_ctx["environ"] = env
        g_ctx["state"] = disk_state
        g_ctx["_reload_state_disk"] = True
        g_ctx.pop("channels_data", None)
        g_ctx.pop("channelsData", None)
        g_ctx["reload_channels"] = True
        g_ctx["check_enabled"] = True
        g_ctx["check_sqlite"] = True
        if "mode" not in g_ctx or not g_ctx["mode"]:
            g_ctx["mode"] = "stop_job" if bound_target.stop_ts is not None else "direct"
        g_ctx["require_ttl"] = (g_ctx["mode"] == "stop_job") or (bound_target.stop_ts is not None)
        if bound_target.plugin_root and not (g_ctx.get("plugin_root") or g_ctx.get("pluginRoot")):
            g_ctx["plugin_root"] = bound_target.plugin_root
        if bound_target.store_root and not (g_ctx.get("db_path") or g_ctx.get("dbPath")):
            g_ctx["db_path"] = ntpath.join(bound_target.store_root, "conversation_summaries.db")
        g_ctx["expected_target"] = bound_target
        if pre_prompt_recheck is not None:
            g_ctx["pre_prompt_recheck"] = pre_prompt_recheck

        # Phase 0: Authoritative entry check via 3-stage final_send_gate on disk state
        entry_gate = final_send_gate(g_job, g_ctx, now_fn=clock_fn)
        if not entry_gate.ok:
            if entry_gate.status == "pending_manual":
                state_mod.set_compacted_record(
                    disk_state,
                    key,
                    {
                        "cid": bound_target.cid,
                        "appDir": bound_target.app_dir,
                        "channel": "acp",
                        "status": "pending_manual",
                        "lastStepIndex": bound_target.baseline_step_index,
                        "attemptedAt": entry_gate.now if entry_gate.now > 0.0 else start_ts,
                        "tokensBefore": bound_target.tokens,
                        "detail": entry_gate.reason,
                    },
                )
                try:
                    persist(disk_state, env)
                except OSError:
                    logger.warning("Failed to record pending_manual for %s", key)
                _sync_caller_state(state, disk_state)
                logger.info(
                    "Candidate %s reached threshold but channel is pending_manual (%s)",
                    key,
                    entry_gate.reason,
                )
                return TransactionResult(status="pending_manual", reason=entry_gate.reason)
            _sync_caller_state(state, disk_state)
            if entry_gate.status == "skip_cwd":
                return TransactionResult(status="skipped", reason=entry_gate.reason)
            return TransactionResult(status=entry_gate.status, reason=entry_gate.reason)

        agy_bin = entry_gate.agy_bin
        ch_entry = entry_gate.channel_entry
        if not agy_bin or ch_entry is None:
            _sync_caller_state(state, disk_state)
            return TransactionResult(status="unavailable", reason="agy_bin_missing")

        # Lock in canonical verified target fields from entry_gate
        bound_target = CompactionTarget(
            cid=entry_gate.cid,
            app_dir=entry_gate.app_dir,
            channel="acp",
            store_root=entry_gate.store_root,
            transcript_path=entry_gate.transcript_path,
            cwd=entry_gate.cwd,
            baseline_step_index=entry_gate.baseline_step_index,
            baseline_file_size=entry_gate.baseline_file_size,
            baseline_prefix_sha256=entry_gate.baseline_prefix_sha256,
            tokens=entry_gate.tokens or bound_target.tokens,
            plugin_root=bound_target.plugin_root,
            stop_ts=bound_target.stop_ts,
        )
        g_job = bound_target.to_gate_job()
        g_ctx["expected_target"] = bound_target
        start_ts = entry_gate.now

        # Phase 1: Atomically persist inFlight(phase="pre_prompt"); abort if persistence fails
        disk_state["inFlight"] = {
            "cid": bound_target.cid,
            "appDir": bound_target.app_dir,
            "channel": bound_target.channel,
            "baselineLastStepIndex": bound_target.baseline_step_index,
            "baselineFileSize": bound_target.baseline_file_size,
            "baselinePrefixSha256": bound_target.baseline_prefix_sha256,
            "tokensBefore": bound_target.tokens,
            "phase": "pre_prompt",
            "startedAt": start_ts,
        }
        try:
            persist(disk_state, env)
        except OSError:
            disk_state["inFlight"] = None
            _sync_caller_state(state, disk_state)
            logger.error("Failed to persist pre_prompt inFlight for %s; refusing to send", key)
            return TransactionResult(status="error", reason="pre_prompt:in_flight_persist_failed")

        tx_token = object()
        with _ACTIVE_TOKENS_LOCK:
            _ACTIVE_PRE_PROMPT_TOKENS[tx_token] = (
                bound_target.app_dir,
                bound_target.cid,
                bound_target.baseline_step_index,
                start_ts,
            )

        compact_timeout = float_env("AGC_COMPACT_TIMEOUT_SEC", agc_env.DEFAULT_COMPACT_TIMEOUT_SEC, env)
        verify_timeout = float_env("AGC_VERIFY_TIMEOUT_SEC", agc_env.DEFAULT_VERIFY_TIMEOUT_SEC, env)
        verify_stable = float_env("AGC_VERIFY_STABLE_SEC", agc_env.DEFAULT_VERIFY_STABLE_SEC, env)
        expected_delta = ch_entry.get("expectedDeltaTypes") or DEFAULT_EXPECTED_DELTA_TYPES

        gemini_dir = agc_env.gemini_dir(env)
        client = AcpClient(agy_bin, gemini_dir, bound_target.app_dir, bound_target.cwd, environ=env)
        deadline = time.monotonic() + max(0.1, compact_timeout)
        force_kill = False

        try:
            # Step 3a: start -> initialize -> session/load (still pre_prompt phase!)
            try:
                client.start()
                client.initialize(deadline)
                client.session_load(bound_target.cid, bound_target.cwd, deadline)
            except AcpError as exc:
                force_kill = True
                err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
                res = _record_pre_prompt_failure(
                    disk_state,
                    key,
                    bound_target.baseline_step_index,
                    bound_target.tokens,
                    str(exc),
                    err_ts,
                    env,
                )
                _sync_caller_state(state, disk_state)
                return res

            # Check remaining deadline right after session/load before running fast pre-persist gate
            if (deadline - time.monotonic()) <= 0:
                force_kill = True
                err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
                res = _record_pre_prompt_failure(
                    disk_state,
                    key,
                    bound_target.baseline_step_index,
                    bound_target.tokens,
                    "acp_timeout:session/prompt",
                    err_ts,
                    env,
                )
                _sync_caller_state(state, disk_state)
                return res

            # Step 3a.5: Fast zero-subprocess pre-persist check (still pre_prompt!);
            # full prompt_sent persist + 3-stage final_send_gate runs inside _session_prompt_compact().
            pre_persist_gate = _fast_pre_persist_check(g_job, g_ctx, clock_fn)
            if not pre_persist_gate.ok:
                force_kill = True
                res = _rollback_provably_unsent(
                    state=disk_state,
                    key=key,
                    baseline_step_index=bound_target.baseline_step_index,
                    tokens=bound_target.tokens,
                    gate_res=pre_persist_gate,
                    persist=persist,
                    env=env,
                    logger=logger,
                )
                _sync_caller_state(state, disk_state)
                return res

            # Recheck remaining deadline BEFORE entering bottom-layer writer
            if (deadline - time.monotonic()) <= 0:
                force_kill = True
                err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
                res = _record_pre_prompt_failure(
                    disk_state,
                    key,
                    bound_target.baseline_step_index,
                    bound_target.tokens,
                    "acp_timeout:session/prompt",
                    err_ts,
                    env,
                )
                _sync_caller_state(state, disk_state)
                return res

            # Step 4: Sole unskippable private prompt write path; _session_prompt_compact() holds
            # GlobalLock, reloads state/channels from disk, persists inFlight.phase="prompt_sent",
            # runs full 3-stage final_send_gate (Stage 3 LAST), and immediately writes stdin.
            try:
                client._session_prompt_compact(
                    bound_target.cid,
                    deadline,
                    gate_job=g_job,
                    gate_ctx=g_ctx,
                    now_fn=clock_fn,
                    _tx_token=tx_token,
                    _save_state_fn=persist,
                )
                if client.last_gate_result is not None and client.last_gate_result.channel_entry is not None:
                    expected_delta = (
                        client.last_gate_result.channel_entry.get("expectedDeltaTypes")
                        or DEFAULT_EXPECTED_DELTA_TYPES
                    )
            except _AcpPromptSentPersistError:
                force_kill = True
                err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
                res = _record_pre_prompt_failure(
                    disk_state,
                    key,
                    bound_target.baseline_step_index,
                    bound_target.tokens,
                    "prompt_sent_persist_failed",
                    err_ts,
                    env,
                )
                _sync_caller_state(state, disk_state)
                return res
            except AcpPreWriteCancelledError as exc:
                force_kill = True
                try:
                    disk_state = state_mod.load_state(env)
                except state_mod.StateCorruptError:
                    pass
                res = _rollback_provably_unsent(
                    state=disk_state,
                    key=key,
                    baseline_step_index=bound_target.baseline_step_index,
                    tokens=bound_target.tokens,
                    gate_res=exc.gate_result,
                    persist=persist,
                    env=env,
                    logger=logger,
                )
                _sync_caller_state(state, disk_state)
                return res
            except AcpTimeoutError as exc:
                force_kill = True
                try:
                    disk_state = state_mod.load_state(env)
                except state_mod.StateCorruptError:
                    pass
                if not exc.write_started:
                    err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
                    res = _record_pre_prompt_failure(
                        disk_state,
                        key,
                        bound_target.baseline_step_index,
                        bound_target.tokens,
                        str(exc),
                        err_ts,
                        env,
                    )
                    _sync_caller_state(state, disk_state)
                    return res
                stage3_now = (
                    client.last_gate_result.now
                    if (client.last_gate_result is not None and client.last_gate_result.now > 0.0)
                    else max(start_ts, _safe_clock_now(clock_fn, start_ts))
                )
                fail_ts = max(start_ts, stage3_now, _safe_clock_now(clock_fn, stage3_now))
                res = _record_prompt_sent_failure(
                    disk_state,
                    key,
                    bound_target.baseline_step_index,
                    bound_target.tokens,
                    str(exc),
                    fail_ts,
                    env,
                    rejected=client.rejected_server_requests,
                )
                _sync_caller_state(state, disk_state)
                return res
            except AcpError as exc:
                force_kill = True
                try:
                    disk_state = state_mod.load_state(env)
                except state_mod.StateCorruptError:
                    pass
                stage3_now = (
                    client.last_gate_result.now
                    if (client.last_gate_result is not None and client.last_gate_result.now > 0.0)
                    else max(start_ts, _safe_clock_now(clock_fn, start_ts))
                )
                fail_ts = max(start_ts, stage3_now, _safe_clock_now(clock_fn, stage3_now))
                res = _record_prompt_sent_failure(
                    disk_state,
                    key,
                    bound_target.baseline_step_index,
                    bound_target.tokens,
                    str(exc),
                    fail_ts,
                    env,
                    rejected=client.rejected_server_requests,
                )
                _sync_caller_state(state, disk_state)
                return res
        finally:
            with _ACTIVE_TOKENS_LOCK:
                _ACTIVE_PRE_PROMPT_TOKENS.pop(tx_token, None)
            client.close(force_kill=force_kill)

        stage3_now = (
            client.last_gate_result.now
            if (client.last_gate_result is not None and client.last_gate_result.now > 0.0)
            else max(start_ts, _safe_clock_now(clock_fn, start_ts))
        )

        # Step 5: Post-verification over stable window after session/prompt returned
        verify = observe_compaction_delta(
            bound_target.transcript_path,
            bound_target.baseline_step_index,
            bound_target.baseline_file_size,
            expected_delta,
            verify_timeout_sec=verify_timeout,
            verify_stable_sec=verify_stable,
            baseline_prefix_sha256=bound_target.baseline_prefix_sha256,
        )
        completion_ts = _safe_clock_now(clock_fn, stage3_now)
        recorded_attempted_at = max(start_ts, stage3_now, completion_ts)

        try:
            disk_state = state_mod.load_state(env)
        except state_mod.StateCorruptError:
            pass

        if not verify.ok:
            res = _record_prompt_sent_failure(
                disk_state,
                key,
                bound_target.baseline_step_index,
                bound_target.tokens,
                f"verify_failed:{verify.reason}",
                recorded_attempted_at,
                env,
                rejected=client.rejected_server_requests,
            )
            _sync_caller_state(state, disk_state)
            return res

        # Success! Anchor attemptedAt at max(stage3_now, completion_ts) without any post-Stage-3 callback (N9/R4C).
        disk_state["inFlight"] = None
        acp_health = disk_state["channelHealth"]["acp"]
        acp_health["consecutiveErrors"] = 0
        state_mod.set_compacted_record(
            disk_state,
            key,
            {
                "cid": bound_target.cid,
                "appDir": bound_target.app_dir,
                "channel": bound_target.channel,
                "status": "ok",
                "lastStepIndex": bound_target.baseline_step_index,
                "attemptedAt": recorded_attempted_at,
                "tokensBefore": bound_target.tokens,
                "detail": "checkpoint_verified",
            },
        )
        try:
            persist(disk_state, env)
        except OSError:
            logger.error("Compaction succeeded for %s but failed to save state", key)
        _sync_caller_state(state, disk_state)
        logger.info(
            "Compaction verified for %s (baseline_step=%d, tokens=%d)",
            key,
            bound_target.baseline_step_index,
            bound_target.tokens,
        )
        return TransactionResult(
            status="ok",
            reason="checkpoint_verified",
            rejected_server_requests=list(client.rejected_server_requests),
        )
