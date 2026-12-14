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
from agc.compact import discover, enabled, state as state_mod, store, uri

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
        pre_write_gate: Callable[[], GateResult] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise AcpTransportError("acp_stdin_unavailable")
        if deadline is not None and (deadline - time.monotonic()) <= 0:
            raise AcpTimeoutError("acp_timeout:stdin_write", write_started=False)

        data = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        # Recheck deadline immediately after JSON encoding before pre_write_gate / writer thread
        if deadline is not None and (deadline - time.monotonic()) <= 0:
            raise AcpTimeoutError("acp_timeout:stdin_write", write_started=False)

        if pre_write_gate is not None:
            gate_res = pre_write_gate()
            if not isinstance(gate_res, GateResult):
                raise AcpPreWriteCancelledError(
                    GateResult(ok=False, status="skipped", reason="invalid_pre_write_gate_result")
                )
            if not gate_res.ok:
                raise AcpPreWriteCancelledError(gate_res)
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
                    if on_before_write is not None:
                        try:
                            on_before_write()
                        except Exception:
                            pass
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

    def request(
        self,
        method: str,
        params: dict[str, Any],
        deadline: float,
        *,
        pre_write_gate: Callable[[], GateResult] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> Any:
        safe_method = _safe_method_name(method)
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
                pre_write_gate=pre_write_gate,
                on_before_write=on_before_write,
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
        return self.request(
            "initialize",
            {"protocolVersion": 1, "clientCapabilities": {}},
            deadline,
        )

    def session_load(self, cid: str, cwd: str, deadline: float) -> Any:
        return self.request(
            "session/load",
            {"sessionId": cid, "cwd": cwd, "mcpServers": []},
            deadline,
        )

    def session_prompt_compact(
        self,
        cid: str,
        deadline: float,
        *,
        pre_write_gate: Callable[[], GateResult] | None = None,
        on_before_write: Callable[[], None] | None = None,
    ) -> Any:
        return self.request(
            "session/prompt",
            {
                "sessionId": cid,
                "prompt": [{"type": "text", "text": "/compact"}],
            },
            deadline,
            pre_write_gate=pre_write_gate,
            on_before_write=on_before_write,
        )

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
                "lastStepIndex": baseline_idx,
                "attemptedAt": ts,
                "tokensBefore": tokens_before,
                "channel": "acp",
                "status": "error",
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
                "lastStepIndex": baseline_idx,
                "attemptedAt": ts,
                "tokensBefore": tokens_before,
                "channel": "acp",
                "status": "unresolved",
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
    if store_channel != "acp" or app_dir not in discover.STANDARD_APP_DIRS:
        return "none", "unsupported_store", None

    ch_health = state.get("channelHealth")
    acp_health = ch_health.get("acp") if isinstance(ch_health, dict) else None
    if not isinstance(acp_health, dict) or not isinstance(acp_health.get("disabled"), bool):
        return "disabled", "channel_health_corrupt", None
    if acp_health["disabled"] is True:
        safe_reason = sanitize_error_reason(acp_health.get("reason") or "channel_disabled")
        return "disabled", safe_reason or "channel_disabled", None

    ch_map = channels_data.get("channels", {})
    entry = ch_map.get(app_dir) if isinstance(ch_map, dict) else None
    if not isinstance(entry, dict):
        return "pending_manual", "no_verification_record", None
    if entry.get("enabled") is not True:
        return "pending_manual", "channel_not_enabled", None
    if entry.get("channel") != "acp":
        return "pending_manual", "invalid_channel_type", None

    entry_app_dir = entry.get("appDir")
    if not isinstance(entry_app_dir, str) or entry_app_dir.strip() != app_dir:
        return "pending_manual", "app_dir_mismatch", None

    entry_host = entry.get("host")
    cur_host = (socket.gethostname() or "").strip()
    if (
        not isinstance(entry_host, str)
        or not entry_host.strip()
        or not cur_host
        or entry_host.strip().lower() != cur_host.lower()
    ):
        return "pending_manual", "host_mismatch", None

    verified_at = entry.get("verifiedAt")
    if (
        not isinstance(verified_at, str)
        or not verified_at.strip()
        or store.parse_timestamp(verified_at) is None
    ):
        return "pending_manual", "invalid_verified_at", None

    verified_cid = entry.get("verifiedConversation")
    if not store.is_valid_conversation_id(verified_cid):
        return "pending_manual", "invalid_verified_conversation", None

    if not _validate_expected_delta_types_field(entry.get("expectedDeltaTypes")):
        return "pending_manual", "invalid_expected_delta_types", None

    # Strict F6 binding validation: all M1 verification continuity fields are mandatory;
    # legacy records missing any of these fields downgrade to pending_manual.
    entry_store_root = entry.get("storeRoot")
    expected_store_root = winpath.normalize(ntpath.join(agc_env.gemini_dir(environ), app_dir))
    if (
        not isinstance(entry_store_root, str)
        or not entry_store_root.strip()
        or not winpath.is_same_path(entry_store_root, expected_store_root)
    ):
        return "pending_manual", "store_root_mismatch", None

    try:
        store.transcript_path_for(expected_store_root, verified_cid)
    except ValueError:
        return "pending_manual", "invalid_verified_conversation", None

    base_step = entry.get("baselineStepIndex")
    if not isinstance(base_step, int) or isinstance(base_step, bool) or base_step < 0:
        return "pending_manual", "invalid_baseline_step_index", None

    base_size = entry.get("baselineFileSize")
    if not isinstance(base_size, int) or isinstance(base_size, bool) or base_size <= 0:
        return "pending_manual", "invalid_baseline_file_size", None

    base_sha = entry.get("baselinePrefixSha256")
    if not store.is_valid_sha256_hex(base_sha):
        return "pending_manual", "invalid_baseline_prefix_sha256", None

    verified_step = entry.get("verifiedStepIndex")
    if (
        not isinstance(verified_step, int)
        or isinstance(verified_step, bool)
        or verified_step <= base_step
    ):
        return "pending_manual", "invalid_verified_step_index", None

    if entry.get("verification") != "baseline_delta_verified":
        return "pending_manual", "invalid_verification_mode", None

    if entry.get("baselineConsumed") is not True:
        return "pending_manual", "baseline_not_consumed", None

    expected_agy_ver = entry.get("agyVersion")
    if not isinstance(expected_agy_ver, str) or not expected_agy_ver.strip():
        return "pending_manual", "missing_agy_version", None

    # Live per-candidate version checks (N2: never cached across candidates)
    agy_bin = discover.discover_agy_bin(environ)
    if not agy_bin:
        return "unavailable", "agy_bin_missing", None

    cur_agy_ver = discover.get_agy_version(agy_bin, environ)
    if not cur_agy_ver or cur_agy_ver != expected_agy_ver:
        return "pending_manual", "agy_version_mismatch", None

    if app_dir == "antigravity":
        expected_ls_ver = entry.get("lsVersion")
        cur_ls_ver = discover.get_desktop_ls_version(environ)
        if (
            not isinstance(expected_ls_ver, str)
            or not expected_ls_ver.strip()
            or not cur_ls_ver
            or cur_ls_ver != expected_ls_ver
        ):
            return "pending_manual", "ls_version_mismatch", None

    return "acp", "ok", entry


def _check_record_dedup_or_cooldown(
    rec: Any,
    last_step_index: int,
    *,
    now: float,
    cooldown_sec: float,
    table_name: str = "compacted",
) -> tuple[bool, str]:
    if rec is None:
        return False, ""
    if not isinstance(rec, dict):
        return True, "state_corrupt"

    valid_statuses = (
        state_mod.VALID_DEDUP_STATUSES
        if table_name == "dedup"
        else state_mod.VALID_COMPACTED_STATUSES
    )
    status = rec.get("status")
    if not isinstance(status, str) or status not in valid_statuses:
        return True, "state_corrupt"

    if status == "unresolved":
        return True, "unresolved_blocked"

    rec_step = rec.get("lastStepIndex")
    if "lastStepIndex" in rec:
        if not isinstance(rec_step, int) or isinstance(rec_step, bool) or rec_step < 0:
            return True, "state_corrupt"

    max_completed = rec.get("maxCompletedStepIndex")
    if "maxCompletedStepIndex" in rec:
        if not isinstance(max_completed, int) or isinstance(max_completed, bool) or max_completed < 0:
            return True, "state_corrupt"
        if last_step_index <= max_completed:
            return True, "resolved_step_dedup" if status == "resolved" else "already_compacted"

    completed_steps = rec.get("completedSteps")
    if "completedSteps" in rec:
        if not isinstance(completed_steps, list):
            return True, "state_corrupt"
        for item in completed_steps:
            if not isinstance(item, int) or isinstance(item, bool) or item < 0:
                return True, "state_corrupt"

    if status in ("ok", "resolved"):
        if isinstance(rec_step, int) and not isinstance(rec_step, bool) and last_step_index <= rec_step:
            return True, "already_compacted" if status == "ok" else "resolved_step_dedup"
        if isinstance(completed_steps, list) and last_step_index in completed_steps:
            return True, "already_compacted" if status == "ok" else "resolved_step_dedup"
    elif isinstance(completed_steps, list) and last_step_index in completed_steps:
        return True, "already_compacted"

    if table_name == "compacted" and status in ("pending_manual", "skip_cwd"):
        return False, ""

    # N8: Every attempted/terminal record in compacted and every record in dedup MUST have
    # a finite positive attemptedAt; missing or null is corruption -> fail closed.
    if "attemptedAt" not in rec or rec["attemptedAt"] is None:
        return True, "state_corrupt"
    attempted = rec["attemptedAt"]
    if (
        not isinstance(attempted, (int, float))
        or isinstance(attempted, bool)
        or not math.isfinite(attempted)
        or float(attempted) <= 0.0
    ):
        return True, "state_corrupt"
    if not isinstance(now, (int, float)) or isinstance(now, bool) or not math.isfinite(now):
        return True, "invalid_now"
    if (float(now) - float(attempted)) < cooldown_sec:
        return True, "cooldown"
    return False, ""


def is_dedup_or_cooldown_blocked(
    state: dict[str, Any],
    app_dir: str,
    cid: str,
    last_step_index: int,
    *,
    now: float,
    cooldown_sec: float,
) -> tuple[bool, str]:
    """Check permanent dedup (ok/unresolved/resolved) and cooldown across both compacted and dedup tables."""
    if not isinstance(state, dict):
        return True, "state_corrupt"
    key = state_mod.make_compacted_key(app_dir, cid)
    for table_name in ("compacted", "dedup"):
        if table_name not in state:
            if table_name == "compacted":
                return True, "state_corrupt"
            continue
        table = state.get(table_name)
        if not isinstance(table, dict):
            return True, "state_corrupt"
        blocked, reason = _check_record_dedup_or_cooldown(
            table.get(key),
            last_step_index,
            now=now,
            cooldown_sec=cooldown_sec,
            table_name=table_name,
        )
        if blocked:
            return True, reason
    return False, ""


def final_send_gate(
    job: dict[str, Any],
    ctx: dict[str, Any],
    now_fn: Callable[[], float] = time.time,
) -> GateResult:
    """Single authoritative send gate re-validating all 7 fresh preconditions without cross-candidate caching.

    Checks:
      1. Plugin enablement (`enabled.is_plugin_enabled`);
      2. Channel verification record completeness & live fresh agy.exe + desktop language_server.exe PE versions;
      3. Valid single-segment `cid` (prior to any path join) and canonical/real `transcriptPath` strictly inside
         `<storeRoot>\\brain\\<cid>\\`;
      4. Fresh SQLite row attribution, CASCADE_RUN_STATUS_IDLE, freshness (>= 2s), not archived, valid workspace `cwd`;
      5. Exact original job `(lastStepIndex, fileSize, prefixSha256)` matching transcript with zero continuation,
         compactable, and meeting threshold/idle bounds;
      6. Stop-job TTL (`0 <= now_fn() - stopTs <= AGC_JOB_TTL_SEC`, finite non-future);
      7. Strictly validated dedup and cooldown using the same injectable clock `now_fn`.
    """
    if not isinstance(job, dict):
        return GateResult(ok=False, status="skipped", reason="invalid_job")
    if not isinstance(ctx, dict):
        return GateResult(ok=False, status="skipped", reason="invalid_ctx")

    env_raw = ctx.get("environ") if ctx.get("environ") is not None else ctx.get("env")
    env = os.environ if env_raw is None else env_raw

    try:
        cur_now = float(now_fn())
    except Exception:
        return GateResult(ok=False, status="skipped", reason="invalid_now")
    if not math.isfinite(cur_now) or cur_now <= 0.0:
        return GateResult(ok=False, status="skipped", reason="invalid_now")

    # 3a. Validate single-segment cid and standard appDir BEFORE any path construction (N1)
    cid_raw = job.get("cid")
    if not store.is_valid_conversation_id(cid_raw):
        return GateResult(ok=False, status="skipped", reason="invalid_cid", now=cur_now)
    cid = cid_raw

    app_dir_raw = job.get("appDir")
    store_channel = str(job.get("storeChannel") or job.get("channel") or "acp")
    if (
        store_channel != "acp"
        or not isinstance(app_dir_raw, str)
        or app_dir_raw.strip() != app_dir_raw
        or app_dir_raw not in discover.STANDARD_APP_DIRS
    ):
        return GateResult(ok=False, status="none", reason="unsupported_store", now=cur_now, cid=cid)
    app_dir = app_dir_raw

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
                now=cur_now,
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
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
        )

    # 1. Plugin enablement (fresh read)
    check_enabled = ctx.get("check_enabled", True)
    plugin_root = ctx.get("plugin_root") or ctx.get("pluginRoot") or job.get("pluginRoot")
    if check_enabled:
        ok_en, en_reason = enabled.is_plugin_enabled(plugin_root=plugin_root, environ=env)
        if not ok_en:
            return GateResult(
                ok=False,
                status="skipped",
                reason=f"disabled:{en_reason}",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                baseline_step_index=baseline_step_index,
            )
    elif agc_env.bool_env("AGC_DISABLE_COMPACT", False, env):
        return GateResult(
            ok=False,
            status="skipped",
            reason="disabled:disabled_by_env",
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
        )

    # 7. Strictly validated dedup & cooldown using the unified injectable clock (N8, N9)
    state = ctx.get("state")
    if not isinstance(state, dict):
        return GateResult(
            ok=False,
            status="skipped",
            reason="state_missing",
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
        )
    cooldown_sec = float_env("AGC_COOLDOWN_SEC", agc_env.DEFAULT_COOLDOWN_SEC, env)
    blocked, block_reason = is_dedup_or_cooldown_blocked(
        state,
        app_dir,
        cid,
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
            baseline_step_index=baseline_step_index,
        )

    # 2. Channel verification record & fresh real-time agy.exe + desktop language_server.exe PE versions (N1, N2)
    if ctx.get("reload_channels"):
        try:
            channels_data = state_mod.load_channels(env)
        except state_mod.ChannelsCorruptError:
            return GateResult(
                ok=False,
                status="skipped",
                reason="channels_corrupt",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                baseline_step_index=baseline_step_index,
            )
    else:
        ch_raw = ctx.get("channels_data") if ctx.get("channels_data") is not None else ctx.get("channelsData")
        channels_data = ch_raw if isinstance(ch_raw, dict) else state_mod.default_channels()

    eff_status, eff_reason, ch_entry = resolve_channel_eligibility(
        app_dir,
        store_channel,
        state,
        channels_data,
        env,
        version_cache=None,
    )
    if eff_status != "acp" or ch_entry is None:
        return GateResult(
            ok=False,
            status=eff_status,
            reason=eff_reason,
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
        )

    # 3b. Canonical and real transcriptPath strictly inside <storeRoot>\brain\<cid>\ (N1)
    tx_raw = job.get("transcriptPath")
    if not isinstance(tx_raw, str) or not tx_raw.strip():
        return GateResult(
            ok=False,
            status="skipped",
            reason="missing_transcript_path",
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
        )
    tx_path_in = tx_raw.strip()
    ok_tx, tx_reason = store.is_transcript_within_store(expected_store_root, cid, tx_path_in)
    if not ok_tx:
        return GateResult(
            ok=False,
            status="skipped",
            reason=tx_reason,
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
        )
    c_root, c_app, c_ch = discover.classify_transcript_store(tx_path_in, env)
    if c_ch != "acp" or c_app != app_dir or not c_root or not winpath.is_same_path(c_root, expected_store_root):
        return GateResult(
            ok=False,
            status="skipped",
            reason="store_classification_mismatch",
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            baseline_step_index=baseline_step_index,
        )
    canonical_tx = store.transcript_path_for(expected_store_root, cid)

    # 6. TTL check for Stop jobs (0 <= now - stopTs <= AGC_JOB_TTL_SEC, finite non-future)
    mode = str(ctx.get("mode") or ("stop_job" if job.get("stopTs") is not None else "idle_scan"))
    require_ttl = bool(ctx.get("require_ttl", mode == "stop_job"))
    if require_ttl or ("stopTs" in job and job.get("stopTs") is not None):
        stop_ts = job.get("stopTs")
        if not isinstance(stop_ts, (int, float)) or isinstance(stop_ts, bool):
            return GateResult(
                ok=False,
                status="skipped",
                reason="invalid_stop_ts",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
            )
        stop_ts_f = float(stop_ts)
        if not math.isfinite(stop_ts_f) or stop_ts_f <= 0.0:
            return GateResult(
                ok=False,
                status="skipped",
                reason="invalid_stop_ts",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
            )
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
                baseline_step_index=baseline_step_index,
            )
        job_ttl_sec = float_env("AGC_JOB_TTL_SEC", agc_env.DEFAULT_JOB_TTL_SEC, env)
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
                baseline_step_index=baseline_step_index,
            )

    # 4a. Fresh archive check and fresh SQLite row attribution / IDLE / freshness (>= 2s)
    archived = store.is_archived(expected_store_root, cid, environ=env)
    if archived is not False:
        return GateResult(
            ok=False,
            status="skipped",
            reason="archived_or_unreadable",
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
        )

    check_sqlite = ctx.get("check_sqlite", True)
    fresh_idle: float | None = None
    fresh_row_uris: str | None = None
    if check_sqlite:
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
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                baseline_step_index=baseline_step_index,
            )
        fresh_idle = cur_now - row.last_modified_ts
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
                baseline_step_index=baseline_step_index,
            )
        fresh_row_uris = row.workspace_uris

    # 5. Exact original baseline (lastStepIndex, fileSize, prefixSha256), zero continuation, compactable, threshold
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
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
        )
    prefix_sha = job.get("prefixSha256")
    if not store.is_valid_sha256_hex(prefix_sha):
        return GateResult(
            ok=False,
            status="skipped",
            reason="invalid_prefix_sha256",
            now=cur_now,
            cid=cid,
            app_dir=app_dir,
            store_root=expected_store_root,
            transcript_path=canonical_tx,
            baseline_step_index=baseline_step_index,
            baseline_file_size=baseline_file_size,
        )
    prefix_sha_norm = prefix_sha.lower()

    analysis = store.analyze_transcript(canonical_tx)
    if not analysis.compactable:
        return GateResult(
            ok=False,
            status="skipped",
            reason=f"not_compactable:{analysis.reason}",
            now=cur_now,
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
            now=cur_now,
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
            now=cur_now,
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
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        min_idle = ctx.get("min_idle_sec")
        if min_idle is not None and fresh_idle is not None and fresh_idle < float(min_idle):
            return GateResult(
                ok=False,
                status="skipped",
                reason="fallback_idle_too_short",
                now=cur_now,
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
        idle_min_sec = float_env("AGC_IDLE_MIN_SEC", agc_env.DEFAULT_IDLE_MIN_SEC, env)
        idle_max_sec = float_env("AGC_IDLE_MAX_SEC", agc_env.DEFAULT_IDLE_MAX_SEC, env)
        if idle_tokens <= 0 or analysis.tokens < idle_tokens:
            return GateResult(
                ok=False,
                status="skipped",
                reason="below_idle_threshold",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        if fresh_idle is not None and (
            fresh_idle < idle_min_sec or (idle_max_sec > 0 and fresh_idle > idle_max_sec)
        ):
            return GateResult(
                ok=False,
                status="skipped",
                reason="idle_window_mismatch",
                now=cur_now,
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
                    now=cur_now,
                    cid=cid,
                    app_dir=app_dir,
                    store_root=expected_store_root,
                    transcript_path=canonical_tx,
                    tokens=analysis.tokens,
                    baseline_step_index=baseline_step_index,
                    baseline_file_size=baseline_file_size,
                    baseline_prefix_sha256=prefix_sha_norm,
                )

    # 4b. Workspace cwd validity (checked after transcript validity so skip_cwd only fires for compactable sessions)
    bound_cwd = str(job.get("cwd") or "").strip()
    if check_sqlite:
        fresh_cwd = uri.first_workspace_path(fresh_row_uris or "")
        if not fresh_cwd or not os.path.isdir(fresh_cwd):
            return GateResult(
                ok=False,
                status="skip_cwd",
                reason="invalid_or_missing_workspace_cwd",
                now=cur_now,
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
                now=cur_now,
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
    else:
        if not bound_cwd or not os.path.isdir(bound_cwd):
            return GateResult(
                ok=False,
                status="skip_cwd",
                reason="invalid_or_missing_workspace_cwd",
                now=cur_now,
                cid=cid,
                app_dir=app_dir,
                store_root=expected_store_root,
                transcript_path=canonical_tx,
                tokens=analysis.tokens,
                baseline_step_index=baseline_step_index,
                baseline_file_size=baseline_file_size,
                baseline_prefix_sha256=prefix_sha_norm,
            )
        resolved_cwd = bound_cwd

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

    agy_bin = discover.discover_agy_bin(env)
    if not agy_bin:
        return GateResult(
            ok=False,
            status="unavailable",
            reason="agy_bin_missing",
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


def _safe_clock_now(clock_fn: Callable[[], float], fallback: float) -> float:
    try:
        val = float(clock_fn())
    except Exception:
        return fallback
    if math.isfinite(val) and val > 0.0:
        return val
    return fallback


def _record_pre_prompt_failure(
    state: dict[str, Any],
    key: str,
    baseline_step_index: int,
    tokens: int,
    reason: str,
    now: float,
    environ: dict[str, str] | None,
) -> TransactionResult:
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
            "lastStepIndex": baseline_step_index,
            "attemptedAt": now,
            "tokensBefore": tokens,
            "channel": "acp",
            "status": "error",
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
            "lastStepIndex": baseline_step_index,
            "attemptedAt": now,
            "tokensBefore": tokens,
            "channel": "acp",
            "status": "unresolved",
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

    The full authoritative 7-check final_send_gate() (including live agy/LS version reads) ALWAYS runs
    immediately after persist(phase='prompt_sent') returns via pre_write_gate before any stdin byte is written.
    """
    env_raw = ctx.get("environ") if ctx.get("environ") is not None else ctx.get("env")
    env = os.environ if env_raw is None else env_raw
    try:
        cur_now = float(now_fn())
    except Exception:
        return GateResult(ok=False, status="skipped", reason="invalid_now")
    if not math.isfinite(cur_now) or cur_now <= 0.0:
        return GateResult(ok=False, status="skipped", reason="invalid_now")

    cid = str(job.get("cid") or "")
    app_dir = str(job.get("appDir") or "")
    store_root = str(job.get("storeRoot") or "")
    tx_path = str(job.get("transcriptPath") or "")
    base_step = int(job.get("lastStepIndex", -1))
    base_size = int(job.get("fileSize", 0))
    base_sha = str(job.get("prefixSha256") or "").lower()

    if ctx.get("check_enabled", True):
        plugin_root = ctx.get("plugin_root") or ctx.get("pluginRoot") or job.get("pluginRoot")
        ok_en, en_reason = enabled.is_plugin_enabled(plugin_root=plugin_root, environ=env)
        if not ok_en:
            return GateResult(ok=False, status="skipped", reason=f"disabled:{en_reason}", now=cur_now)
    elif agc_env.bool_env("AGC_DISABLE_COMPACT", False, env):
        return GateResult(ok=False, status="skipped", reason="disabled:disabled_by_env", now=cur_now)

    mode = str(ctx.get("mode") or ("stop_job" if job.get("stopTs") is not None else "idle_scan"))
    require_ttl = bool(ctx.get("require_ttl", mode == "stop_job"))
    if require_ttl or ("stopTs" in job and job.get("stopTs") is not None):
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

    pre_delta = store.read_steps_after(
        tx_path,
        base_step,
        base_size,
        baseline_prefix_sha256=base_sha,
    )
    if not pre_delta.ok or pre_delta.steps or pre_delta.file_size != base_size:
        return GateResult(ok=False, status="skipped", reason="pre_prompt_transcript_changed", now=cur_now)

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
                now=cur_now,
            )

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
        state_mod.set_compacted_record(
            state,
            key,
            {
                "lastStepIndex": baseline_step_index,
                "attemptedAt": gate_res.now if gate_res.now > 0.0 else time.time(),
                "tokensBefore": tokens,
                "channel": "acp",
                "status": "pending_manual",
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


def execute_compaction_transaction(
    *,
    state: dict[str, Any],
    channels_data: dict[str, Any],
    app_dir: str,
    store_channel: str,
    cid: str,
    cwd: str,
    transcript_path: str,
    baseline_step_index: int,
    baseline_file_size: int,
    tokens: int,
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
    """Execute the v2.1 at-most-once compaction transaction (caller must hold global FileLock).

    Enforces final_send_gate() before starting ACP, after session/load before persisting prompt_sent,
    and AGAIN via pre_write_gate immediately after persist(phase="prompt_sent") returns and before any
    byte is written to stdin (N10). Cooldown attemptedAt is anchored at actual send/completion time (N9).
    """
    _ = version_cache  # Explicitly never reuse batch version cache (N2)
    env = os.environ if environ is None else environ
    if now_fn is not None:
        clock_fn: Callable[[], float] = now_fn
    elif now is not None:
        _fixed_now = float(now)
        clock_fn = lambda: _fixed_now  # noqa: E731
    else:
        clock_fn = time.time

    start_ts = _safe_clock_now(clock_fn, time.time())
    key = state_mod.make_compacted_key(app_dir, cid)
    logger = agc_log.get_logger("compact.channels", env)
    persist = save_state_fn or state_mod.save_state

    # Resolve baseline prefix SHA-256 upfront only when cid is valid and sha wasn't supplied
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

    g_job: dict[str, Any] = dict(gate_job) if isinstance(gate_job, dict) else {}
    g_job.setdefault("cid", cid)
    g_job.setdefault("appDir", app_dir)
    g_job.setdefault("storeChannel", store_channel)
    g_job.setdefault("transcriptPath", transcript_path)
    g_job.setdefault("lastStepIndex", baseline_step_index)
    g_job.setdefault("fileSize", baseline_file_size)
    g_job.setdefault("tokens", tokens)
    g_job.setdefault("cwd", cwd)
    if resolved_prefix_sha is not None and "prefixSha256" not in g_job:
        g_job["prefixSha256"] = resolved_prefix_sha
    if "storeRoot" not in g_job and app_dir in discover.STANDARD_APP_DIRS:
        g_job["storeRoot"] = winpath.normalize(ntpath.join(agc_env.gemini_dir(env), app_dir))

    if isinstance(gate_ctx, dict):
        g_ctx: dict[str, Any] = dict(gate_ctx)
        g_ctx.setdefault("environ", env)
        g_ctx.setdefault("state", state)
        g_ctx.setdefault("channels_data", channels_data)
    else:
        g_ctx = {
            "environ": env,
            "state": state,
            "channels_data": channels_data,
            "reload_channels": False,
            "mode": "direct",
            "check_enabled": False,
            "check_sqlite": False,
            "require_ttl": False,
        }
    if pre_prompt_recheck is not None:
        g_ctx["pre_prompt_recheck"] = pre_prompt_recheck

    # Phase 0: Authoritative entry check via final_send_gate (fresh versions, cid, path, baseline, dedup/cooldown)
    entry_gate = final_send_gate(g_job, g_ctx, now_fn=clock_fn)
    if not entry_gate.ok:
        if entry_gate.status == "pending_manual":
            state_mod.set_compacted_record(
                state,
                key,
                {
                    "lastStepIndex": baseline_step_index,
                    "attemptedAt": entry_gate.now if entry_gate.now > 0.0 else start_ts,
                    "tokensBefore": tokens,
                    "channel": "acp",
                    "status": "pending_manual",
                    "detail": entry_gate.reason,
                },
            )
            try:
                persist(state, env)
            except OSError:
                logger.warning("Failed to record pending_manual for %s", key)
            logger.info(
                "Candidate %s reached threshold but channel is pending_manual (%s)",
                key,
                entry_gate.reason,
            )
            return TransactionResult(status="pending_manual", reason=entry_gate.reason)
        if entry_gate.status == "skip_cwd":
            return TransactionResult(status="skipped", reason=entry_gate.reason)
        return TransactionResult(status=entry_gate.status, reason=entry_gate.reason)

    agy_bin = entry_gate.agy_bin
    ch_entry = entry_gate.channel_entry
    if not agy_bin or ch_entry is None:
        return TransactionResult(status="unavailable", reason="agy_bin_missing")

    resolved_prefix_sha = entry_gate.baseline_prefix_sha256
    canonical_tx = entry_gate.transcript_path
    resolved_cwd = entry_gate.cwd
    g_job["transcriptPath"] = canonical_tx
    g_job["cwd"] = resolved_cwd
    g_job["prefixSha256"] = resolved_prefix_sha
    start_ts = entry_gate.now

    # Phase 1: Atomically persist inFlight(phase="pre_prompt"); abort if persistence fails
    state["inFlight"] = {
        "cid": cid,
        "appDir": app_dir,
        "channel": "acp",
        "baselineLastStepIndex": baseline_step_index,
        "baselineFileSize": baseline_file_size,
        "baselinePrefixSha256": resolved_prefix_sha,
        "tokensBefore": tokens,
        "phase": "pre_prompt",
        "startedAt": start_ts,
    }
    try:
        persist(state, env)
    except OSError:
        state["inFlight"] = None
        logger.error("Failed to persist pre_prompt inFlight for %s; refusing to send", key)
        return TransactionResult(status="error", reason="pre_prompt:in_flight_persist_failed")

    compact_timeout = float_env("AGC_COMPACT_TIMEOUT_SEC", agc_env.DEFAULT_COMPACT_TIMEOUT_SEC, env)
    verify_timeout = float_env("AGC_VERIFY_TIMEOUT_SEC", agc_env.DEFAULT_VERIFY_TIMEOUT_SEC, env)
    verify_stable = float_env("AGC_VERIFY_STABLE_SEC", agc_env.DEFAULT_VERIFY_STABLE_SEC, env)
    expected_delta = ch_entry.get("expectedDeltaTypes") or DEFAULT_EXPECTED_DELTA_TYPES

    gemini_dir = agc_env.gemini_dir(env)
    client = AcpClient(agy_bin, gemini_dir, app_dir, resolved_cwd, environ=env)
    deadline = time.monotonic() + max(0.1, compact_timeout)
    force_kill = False
    send_clock: dict[str, float | None] = {"ts": None}

    def _capture_send_ts() -> None:
        send_clock["ts"] = max(start_ts, _safe_clock_now(clock_fn, start_ts))

    def _pre_write_gate() -> GateResult:
        res = final_send_gate(g_job, g_ctx, now_fn=clock_fn)
        if res.ok and res.channel_entry is not None:
            nonlocal expected_delta
            expected_delta = res.channel_entry.get("expectedDeltaTypes") or DEFAULT_EXPECTED_DELTA_TYPES
        return res

    try:
        # Step 3a: start -> initialize -> session/load (still pre_prompt phase!)
        try:
            client.start()
            client.initialize(deadline)
            client.session_load(cid, resolved_cwd, deadline)
        except AcpTimeoutError as exc:
            force_kill = True
            err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
            return _record_pre_prompt_failure(
                state, key, baseline_step_index, tokens, str(exc), err_ts, env
            )
        except AcpError as exc:
            force_kill = True
            err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
            return _record_pre_prompt_failure(
                state, key, baseline_step_index, tokens, str(exc), err_ts, env
            )

        # Check remaining deadline right after session/load before running fast pre-persist gate
        if (deadline - time.monotonic()) <= 0:
            force_kill = True
            err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
            return _record_pre_prompt_failure(
                state, key, baseline_step_index, tokens, "acp_timeout:session/prompt", err_ts, env
            )

        # Step 3a.5: Fast zero-subprocess pre-persist check (still pre_prompt!);
        # full 7-check final_send_gate() runs immediately after persist("prompt_sent") via pre_write_gate.
        pre_persist_gate = _fast_pre_persist_check(g_job, g_ctx, clock_fn)
        if not pre_persist_gate.ok:
            force_kill = True
            return _rollback_provably_unsent(
                state=state,
                key=key,
                baseline_step_index=baseline_step_index,
                tokens=tokens,
                gate_res=pre_persist_gate,
                persist=persist,
                env=env,
                logger=logger,
            )

        # Recheck remaining deadline BEFORE transitioning to prompt_sent!
        if (deadline - time.monotonic()) <= 0:
            force_kill = True
            err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
            return _record_pre_prompt_failure(
                state, key, baseline_step_index, tokens, "acp_timeout:session/prompt", err_ts, env
            )

        # Step 3b: Atomically update inFlight.phase = "prompt_sent" BEFORE writing prompt to stdin
        state["inFlight"]["phase"] = "prompt_sent"
        try:
            persist(state, env)
        except OSError:
            # Did NOT send prompt -> treat as pre_prompt failure (§3.5 #3 & #6)
            force_kill = True
            err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
            return _record_pre_prompt_failure(
                state,
                key,
                baseline_step_index,
                tokens,
                "prompt_sent_persist_failed",
                err_ts,
                env,
            )

        # Step 4: Send session/prompt "/compact" with mandatory post-persist, pre-write final_send_gate (N10).
        # If final_send_gate fails after persist("prompt_sent") returns and before any byte is written to stdin,
        # AcpPreWriteCancelledError aborts with 0 stdin bytes and cleanly rolls back inFlight = None.
        try:
            client.session_prompt_compact(
                cid,
                deadline,
                pre_write_gate=_pre_write_gate,
                on_before_write=_capture_send_ts,
            )
        except AcpPreWriteCancelledError as exc:
            force_kill = True
            return _rollback_provably_unsent(
                state=state,
                key=key,
                baseline_step_index=baseline_step_index,
                tokens=tokens,
                gate_res=exc.gate_result,
                persist=persist,
                env=env,
                logger=logger,
            )
        except AcpTimeoutError as exc:
            force_kill = True
            if not exc.write_started:
                err_ts = max(start_ts, _safe_clock_now(clock_fn, start_ts))
                return _record_pre_prompt_failure(
                    state,
                    key,
                    baseline_step_index,
                    tokens,
                    str(exc),
                    err_ts,
                    env,
                )
            base_send_ts = send_clock["ts"] if send_clock["ts"] is not None else max(
                start_ts, _safe_clock_now(clock_fn, start_ts)
            )
            fail_ts = max(base_send_ts, _safe_clock_now(clock_fn, base_send_ts))
            return _record_prompt_sent_failure(
                state,
                key,
                baseline_step_index,
                tokens,
                str(exc),
                fail_ts,
                env,
                rejected=client.rejected_server_requests,
            )
        except AcpError as exc:
            force_kill = True
            base_send_ts = send_clock["ts"] if send_clock["ts"] is not None else max(
                start_ts, _safe_clock_now(clock_fn, start_ts)
            )
            fail_ts = max(base_send_ts, _safe_clock_now(clock_fn, base_send_ts))
            return _record_prompt_sent_failure(
                state,
                key,
                baseline_step_index,
                tokens,
                str(exc),
                fail_ts,
                env,
                rejected=client.rejected_server_requests,
            )
    finally:
        client.close(force_kill=force_kill)

    effective_send_ts = (
        send_clock["ts"]
        if send_clock["ts"] is not None
        else max(start_ts, _safe_clock_now(clock_fn, start_ts))
    )

    # Step 5: Post-verification over stable window after session/prompt returned
    verify = observe_compaction_delta(
        canonical_tx,
        baseline_step_index,
        baseline_file_size,
        expected_delta,
        verify_timeout_sec=verify_timeout,
        verify_stable_sec=verify_stable,
        baseline_prefix_sha256=resolved_prefix_sha,
    )
    completion_ts = _safe_clock_now(clock_fn, effective_send_ts)
    recorded_attempted_at = max(effective_send_ts, completion_ts)

    if not verify.ok:
        return _record_prompt_sent_failure(
            state,
            key,
            baseline_step_index,
            tokens,
            f"verify_failed:{verify.reason}",
            recorded_attempted_at,
            env,
            rejected=client.rejected_server_requests,
        )

    # Success! Anchor attemptedAt at actual send/completion clock (N9).
    state["inFlight"] = None
    acp_health = state["channelHealth"]["acp"]
    acp_health["consecutiveErrors"] = 0
    state_mod.set_compacted_record(
        state,
        key,
        {
            "lastStepIndex": baseline_step_index,
            "attemptedAt": recorded_attempted_at,
            "tokensBefore": tokens,
            "channel": "acp",
            "status": "ok",
            "detail": "checkpoint_verified",
        },
    )
    try:
        persist(state, env)
    except OSError:
        logger.error("Compaction succeeded for %s but failed to save state", key)
    logger.info("Compaction verified for %s (baseline_step=%d, tokens=%d)", key, baseline_step_index, tokens)
    return TransactionResult(
        status="ok",
        reason="checkpoint_verified",
        rejected_server_requests=list(client.rejected_server_requests),
    )
