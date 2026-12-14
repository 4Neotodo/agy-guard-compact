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
from agc.compact import discover, state as state_mod, store

CREATE_NO_WINDOW = 0x08000000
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
    ) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise AcpTransportError("acp_stdin_unavailable")
        if deadline is not None and (deadline - time.monotonic()) <= 0:
            raise AcpTimeoutError("acp_timeout:stdin_write", write_started=False)

        data = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        # Recheck deadline immediately after JSON encoding before spawning writer thread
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

    def request(
        self,
        method: str,
        params: dict[str, Any],
        deadline: float,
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

    def session_prompt_compact(self, cid: str, deadline: float) -> Any:
        return self.request(
            "session/prompt",
            {
                "sessionId": cid,
                "prompt": [{"type": "text", "text": "/compact"}],
            },
            deadline,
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

    - phase == 'pre_prompt': provably not sent -> clear inFlight, count consecutiveErrors (>=3 disables).
    - phase == 'prompt_sent' (or unknown): possibly sent -> mark unresolved permanently & disable channel.
    Returns True if a stale inFlight was recovered.
    """
    inf = state.get("inFlight")
    if not isinstance(inf, dict):
        return False

    ts = time.time() if now is None else now
    phase = inf.get("phase")
    cid = str(inf.get("cid") or "")
    app_dir = str(inf.get("appDir") or "")
    raw_base_idx = inf.get("baselineLastStepIndex")
    baseline_idx = (
        raw_base_idx
        if isinstance(raw_base_idx, int) and not isinstance(raw_base_idx, bool) and raw_base_idx >= 0
        else 0
    )
    key = state_mod.make_compacted_key(app_dir, cid)
    acp_health = state["channelHealth"]["acp"]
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
                "tokensBefore": int(inf.get("tokensBefore") or 0),
                "channel": "acp",
                "status": "error",
                "detail": "stale_in_flight_pre_prompt",
            },
        )
        logger.warning("Recovered stale pre_prompt inFlight for %s", key)
    else:
        safe_phase = phase if phase in ("pre_prompt", "prompt_sent") else "unknown"
        acp_health["disabled"] = True
        acp_health["reason"] = f"unresolved:stale_in_flight:{safe_phase}"
        state_mod.set_compacted_record(
            state,
            key,
            {
                "lastStepIndex": baseline_idx,
                "attemptedAt": ts,
                "tokensBefore": int(inf.get("tokensBefore") or 0),
                "channel": "acp",
                "status": "unresolved",
                "detail": f"stale_in_flight:{safe_phase}",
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
    version_cache: dict[str, str | None] | None = None,
) -> tuple[str, str, dict[str, Any] | None]:
    """Compute effective channel status = explicit enabled intersect valid verification record."""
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
    if not isinstance(verified_cid, str) or not verified_cid.strip():
        return "pending_manual", "missing_verification_evidence", None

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

    cache = version_cache if version_cache is not None else {}
    if "agy_bin" not in cache:
        cache["agy_bin"] = discover.discover_agy_bin(environ)
    agy_bin = cache["agy_bin"]
    if not agy_bin:
        return "unavailable", "agy_bin_missing", None

    if "agy_version" not in cache:
        cache["agy_version"] = discover.get_agy_version(agy_bin, environ)
    cur_agy_ver = cache["agy_version"]
    if not cur_agy_ver or cur_agy_ver != expected_agy_ver:
        return "pending_manual", "agy_version_mismatch", None

    if app_dir == "antigravity":
        expected_ls_ver = entry.get("lsVersion")
        if "ls_version" not in cache:
            cache["ls_version"] = discover.get_desktop_ls_version(environ)
        cur_ls_ver = cache["ls_version"]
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
) -> tuple[bool, str]:
    if rec is None:
        return False, ""
    if not isinstance(rec, dict):
        return True, "state_corrupt"

    status = rec.get("status")
    if not isinstance(status, str) or status not in state_mod.VALID_COMPACTED_STATUSES:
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

    if status in ("pending_manual", "skip_cwd"):
        return False, ""

    if "attemptedAt" in rec and rec["attemptedAt"] is not None:
        attempted = rec["attemptedAt"]
        if not isinstance(attempted, (int, float)) or isinstance(attempted, bool) or not math.isfinite(attempted):
            return True, "state_corrupt"
        if (now - float(attempted)) < cooldown_sec:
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
    key = state_mod.make_compacted_key(app_dir, cid)
    for table_name in ("compacted", "dedup"):
        table = state.get(table_name)
        if not isinstance(table, dict):
            continue
        blocked, reason = _check_record_dedup_or_cooldown(
            table.get(key),
            last_step_index,
            now=now,
            cooldown_sec=cooldown_sec,
        )
        if blocked:
            return True, reason
    return False, ""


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
    version_cache: dict[str, str | None] | None = None,
    save_state_fn: Callable[..., None] | None = None,
    baseline_prefix_sha256: str | None = None,
    pre_prompt_recheck: Callable[[], tuple[bool, str]] | None = None,
) -> TransactionResult:
    """Execute the v2.1 at-most-once compaction transaction (caller must hold global FileLock)."""
    env = os.environ if environ is None else environ
    ts = time.time() if now is None else now
    key = state_mod.make_compacted_key(app_dir, cid)
    logger = agc_log.get_logger("compact.channels", env)
    persist = save_state_fn or state_mod.save_state

    cooldown_sec = float_env("AGC_COOLDOWN_SEC", agc_env.DEFAULT_COOLDOWN_SEC, env)
    blocked, block_reason = is_dedup_or_cooldown_blocked(
        state,
        app_dir,
        cid,
        baseline_step_index,
        now=ts,
        cooldown_sec=cooldown_sec,
    )
    if blocked:
        return TransactionResult(status="skipped", reason=block_reason)

    eff_status, eff_reason, ch_entry = resolve_channel_eligibility(
        app_dir,
        store_channel,
        state,
        channels_data,
        env,
        version_cache=version_cache,
    )

    if eff_status == "pending_manual":
        state_mod.set_compacted_record(
            state,
            key,
            {
                "lastStepIndex": baseline_step_index,
                "attemptedAt": ts,
                "tokensBefore": tokens,
                "channel": "acp",
                "status": "pending_manual",
                "detail": eff_reason,
            },
        )
        try:
            persist(state, env)
        except OSError:
            logger.warning("Failed to record pending_manual for %s", key)
        logger.info("Candidate %s reached threshold but channel is pending_manual (%s)", key, eff_reason)
        return TransactionResult(status="pending_manual", reason=eff_reason)

    if eff_status != "acp" or ch_entry is None:
        return TransactionResult(status=eff_status, reason=eff_reason)

    cache = version_cache if version_cache is not None else {}
    agy_bin = cache.get("agy_bin") or discover.discover_agy_bin(env)
    if not agy_bin:
        return TransactionResult(status="unavailable", reason="agy_bin_missing")

    # Capture or verify baseline prefix SHA-256 and file stability before starting ACP
    cur_prefix_sha = store.compute_file_prefix_sha256(transcript_path, max(0, int(baseline_file_size)))
    if cur_prefix_sha is None:
        return TransactionResult(status="skipped", reason="baseline_unavailable")
    if baseline_prefix_sha256 is not None:
        if cur_prefix_sha != str(baseline_prefix_sha256).strip().lower():
            return TransactionResult(status="skipped", reason="baseline_prefix_changed")
        resolved_prefix_sha = str(baseline_prefix_sha256).strip().lower()
    else:
        resolved_prefix_sha = cur_prefix_sha

    pre_start_delta = store.read_steps_after(
        transcript_path,
        baseline_step_index,
        baseline_file_size,
        baseline_prefix_sha256=resolved_prefix_sha,
    )
    if not pre_start_delta.ok or pre_start_delta.steps or pre_start_delta.file_size != baseline_file_size:
        return TransactionResult(status="skipped", reason="baseline_changed")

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
        "startedAt": ts,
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
    client = AcpClient(agy_bin, gemini_dir, app_dir, cwd, environ=env)
    deadline = time.monotonic() + max(0.1, compact_timeout)
    force_kill = False

    try:
        # Step 3a: start -> initialize -> session/load (still pre_prompt phase!)
        try:
            client.start()
            client.initialize(deadline)
            client.session_load(cid, cwd, deadline)
        except AcpTimeoutError as exc:
            force_kill = True
            return _record_pre_prompt_failure(
                state, key, baseline_step_index, tokens, str(exc), ts, env
            )
        except AcpError as exc:
            force_kill = True
            return _record_pre_prompt_failure(
                state, key, baseline_step_index, tokens, str(exc), ts, env
            )

        # Step 3a.5: Mandatory post-session/load, pre-prompt recheck (still inside global lock & pre_prompt!)
        pre_delta = store.read_steps_after(
            transcript_path,
            baseline_step_index,
            baseline_file_size,
            baseline_prefix_sha256=resolved_prefix_sha,
        )
        if not pre_delta.ok or pre_delta.steps or pre_delta.file_size != baseline_file_size:
            state["inFlight"] = None
            try:
                persist(state, env)
            except OSError:
                pass
            logger.info("Aborted %s before prompt_sent: transcript changed during session/load", key)
            return TransactionResult(status="skipped", reason="pre_prompt_recheck_transcript_changed")

        if pre_prompt_recheck is not None:
            try:
                recheck_ok, recheck_reason = pre_prompt_recheck()
            except Exception:
                recheck_ok, recheck_reason = False, "recheck_exception"
            if not recheck_ok:
                state["inFlight"] = None
                try:
                    persist(state, env)
                except OSError:
                    pass
                logger.info("Aborted %s before prompt_sent: recheck failed (%s)", key, recheck_reason)
                return TransactionResult(status="skipped", reason=f"pre_prompt_recheck:{recheck_reason}")

        # Check remaining deadline BEFORE transitioning to prompt_sent!
        if (deadline - time.monotonic()) <= 0:
            force_kill = True
            return _record_pre_prompt_failure(
                state, key, baseline_step_index, tokens, "acp_timeout:session/prompt", ts, env
            )

        # Step 3b: Atomically update inFlight.phase = "prompt_sent" BEFORE writing prompt to stdin
        state["inFlight"]["phase"] = "prompt_sent"
        try:
            persist(state, env)
        except OSError:
            # Did NOT send prompt -> treat as pre_prompt failure (§3.5 #3 & #6)
            force_kill = True
            return _record_pre_prompt_failure(
                state,
                key,
                baseline_step_index,
                tokens,
                "prompt_sent_persist_failed",
                ts,
                env,
            )

        # Step 4: Send session/prompt "/compact"
        # If timeout occurred BEFORE stdin.write began (write_started=False), keep pre_prompt semantics;
        # once stdin.write has started (or any other ACP error occurs), treat conservatively as unresolved.
        try:
            client.session_prompt_compact(cid, deadline)
        except AcpTimeoutError as exc:
            force_kill = True
            if not exc.write_started:
                return _record_pre_prompt_failure(
                    state,
                    key,
                    baseline_step_index,
                    tokens,
                    str(exc),
                    ts,
                    env,
                )
            return _record_prompt_sent_failure(
                state,
                key,
                baseline_step_index,
                tokens,
                str(exc),
                ts,
                env,
                rejected=client.rejected_server_requests,
            )
        except AcpError as exc:
            force_kill = True
            return _record_prompt_sent_failure(
                state,
                key,
                baseline_step_index,
                tokens,
                str(exc),
                ts,
                env,
                rejected=client.rejected_server_requests,
            )
    finally:
        client.close(force_kill=force_kill)

    # Step 5: Post-verification over stable window after session/prompt returned
    verify = observe_compaction_delta(
        transcript_path,
        baseline_step_index,
        baseline_file_size,
        expected_delta,
        verify_timeout_sec=verify_timeout,
        verify_stable_sec=verify_stable,
        baseline_prefix_sha256=resolved_prefix_sha,
    )
    if not verify.ok:
        return _record_prompt_sent_failure(
            state,
            key,
            baseline_step_index,
            tokens,
            f"verify_failed:{verify.reason}",
            ts,
            env,
            rejected=client.rejected_server_requests,
        )

    # Success!
    state["inFlight"] = None
    acp_health = state["channelHealth"]["acp"]
    acp_health["consecutiveErrors"] = 0
    state_mod.set_compacted_record(
        state,
        key,
        {
            "lastStepIndex": baseline_step_index,
            "attemptedAt": ts,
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
