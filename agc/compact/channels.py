"""Gated ACP compaction channel, post-verification observer, and at-most-once transaction."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
import os
import queue
import subprocess
import threading
import time
from typing import Any, Callable, Iterable

from agc.common import env as agc_env
from agc.common import log as agc_log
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


class AcpError(RuntimeError):
    """Base error for ACP transport/protocol failures."""


class AcpTransportError(AcpError):
    """Subprocess spawn/EOF/broken-pipe error."""


class AcpTimeoutError(AcpError):
    """Monotonic deadline expired during ACP exchange."""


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
) -> tuple[str, str]:
    """Evaluate all post-baseline delta steps against expectedDeltaTypes whitelist.

    Returns:
      - ("failed", reason): any non-whitelisted step (including PLANNER_RESPONSE or tool steps
        before OR after CHECKPOINT), invalid user input, or failed checkpoint.
      - ("candidate_ok", "checkpoint_observed"): every step is whitelisted and at least one
        structured completed CHECKPOINT exists.
      - ("pending", "checkpoint_in_progress"): checkpoint present but still running.
      - ("waiting", "no_checkpoint_yet"): all observed steps are whitelisted but no CHECKPOINT yet.
    """
    allowed = sanitize_expected_delta_types(expected_delta_types)
    saw_done_checkpoint = False
    saw_pending_checkpoint = False

    for st in steps:
        if not isinstance(st, dict):
            return "failed", "invalid_step_object"
        stype = st.get("type")
        if not isinstance(stype, str) or not stype:
            return "failed", "missing_step_type"

        upper = stype.upper()
        if upper == "PLANNER_RESPONSE" or upper in FORBIDDEN_DELTA_TYPES or "TOOL" in upper:
            return "failed", f"forbidden_step_type:{stype}"
        if st.get("tool_calls"):
            return "failed", "unexpected_tool_calls"

        if stype not in allowed:
            return "failed", f"unexpected_step_type:{stype}"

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
                return "failed", f"checkpoint_bad_status:{status}"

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
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> VerifyResult:
    """Observe transcript delta after session/prompt returns until stable window completes or timeout.

    Never declares success on the first observation of CHECKPOINT when verify_stable_sec > 0;
    exits promptly once stable_sec elapses without changes, and fails immediately if any
    non-whitelisted step appears before or after CHECKPOINT.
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
        )
        if res.truncated or (not res.ok and not res.partial):
            return VerifyResult(ok=False, reason=res.reason, steps=res.steps)

        if res.partial:
            stable_since = None
            last_sig = None
        else:
            last_steps = res.steps
            verdict, detail = evaluate_delta(res.steps, expected_delta_types)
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
            raise AcpTransportError(f"spawn_failed:{exc}") from exc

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

    def _send_json(self, obj: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise AcpTransportError("stdin_unavailable")
        data = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            proc.stdin.write(data)
            proc.stdin.flush()
        except OSError as exc:
            raise AcpTransportError(f"stdin_write_failed:{exc}") from exc

    def _reject_server_request(self, msg: dict[str, Any]) -> None:
        method = str(msg.get("method", ""))
        self.rejected_server_requests.append(method)
        reply = {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "error": {
                "code": -32000,
                "message": f"Server request '{method}' rejected by agy-guard-compact",
            },
        }
        try:
            self._send_json(reply)
        except AcpTransportError:
            pass

    def request(
        self,
        method: str,
        params: dict[str, Any],
        deadline: float,
    ) -> Any:
        self._next_id += 1
        req_id = self._next_id
        self._send_json(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params,
            }
        )
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AcpTimeoutError(f"timeout_waiting_for:{method}")
            try:
                kind, payload = self._events.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                continue

            if kind == "eof":
                raise AcpTransportError(f"eof_waiting_for:{method}")
            if kind == "server_request":
                self._reject_server_request(payload)
                continue
            if kind == "response" and payload.get("id") == req_id:
                if "error" in payload and payload["error"] is not None:
                    err = payload["error"]
                    code = err.get("code") if isinstance(err, dict) else None
                    message = err.get("message") if isinstance(err, dict) else str(err)
                    raise AcpRpcError(f"rpc_error:{method}:{code}:{message}")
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
    baseline_idx = inf.get("baselineLastStepIndex", -1)
    key = state_mod.make_compacted_key(app_dir, cid)
    acp_health = state["channelHealth"]["acp"]
    logger = agc_log.get_logger("compact.channels", environ)

    state["inFlight"] = None
    if phase == "pre_prompt":
        acp_health["consecutiveErrors"] = int(acp_health.get("consecutiveErrors", 0)) + 1
        if acp_health["consecutiveErrors"] >= MAX_CONSECUTIVE_PRE_PROMPT_ERRORS:
            acp_health["disabled"] = True
            acp_health["reason"] = "consecutive_pre_prompt_errors"
        state["compacted"][key] = {
            "lastStepIndex": baseline_idx,
            "attemptedAt": ts,
            "tokensBefore": int(inf.get("tokensBefore") or 0),
            "channel": "acp",
            "status": "error",
            "detail": "stale_in_flight_pre_prompt",
        }
        logger.warning("Recovered stale pre_prompt inFlight for %s", key)
    else:
        acp_health["disabled"] = True
        acp_health["reason"] = f"stale_in_flight_prompt_sent:{key}"
        state["compacted"][key] = {
            "lastStepIndex": baseline_idx,
            "attemptedAt": ts,
            "tokensBefore": int(inf.get("tokensBefore") or 0),
            "channel": "acp",
            "status": "unresolved",
            "detail": f"stale_in_flight:{phase}",
        }
        logger.error(
            "Recovered stale prompt_sent inFlight for %s -> unresolved; channel disabled",
            key,
        )

    state_mod.save_state(state, environ)
    return True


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

    acp_health = state.get("channelHealth", {}).get("acp", {})
    if acp_health.get("disabled") is True:
        return "disabled", str(acp_health.get("reason") or "channel_disabled"), None

    ch_map = channels_data.get("channels", {})
    entry = ch_map.get(app_dir) if isinstance(ch_map, dict) else None
    if not isinstance(entry, dict):
        return "pending_manual", "no_verification_record", None
    if entry.get("enabled") is not True:
        return "pending_manual", "channel_not_enabled", None
    if entry.get("channel") != "acp":
        return "pending_manual", "invalid_channel_type", None
    if not entry.get("verifiedAt") or not entry.get("verifiedConversation"):
        return "pending_manual", "missing_verification_evidence", None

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


def is_dedup_or_cooldown_blocked(
    state: dict[str, Any],
    app_dir: str,
    cid: str,
    last_step_index: int,
    *,
    now: float,
    cooldown_sec: float,
) -> tuple[bool, str]:
    """Check permanent dedup (ok/unresolved for same step) and per-conversation cooldown."""
    key = state_mod.make_compacted_key(app_dir, cid)
    rec = state.get("compacted", {}).get(key)
    if not isinstance(rec, dict):
        return False, ""

    status = rec.get("status")
    rec_step = rec.get("lastStepIndex")
    if status == "unresolved":
        return True, "unresolved_blocked"
    if status == "ok" and rec_step == last_step_index:
        return True, "already_compacted"

    if status in ("pending_manual", "skip_cwd", "resolved"):
        return False, ""

    attempted = rec.get("attemptedAt")
    if isinstance(attempted, (int, float)) and not isinstance(attempted, bool):
        if (now - float(attempted)) < cooldown_sec:
            return True, "cooldown"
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
    state["inFlight"] = None
    acp_health = state["channelHealth"]["acp"]
    acp_health["consecutiveErrors"] = int(acp_health.get("consecutiveErrors", 0)) + 1
    if acp_health["consecutiveErrors"] >= MAX_CONSECUTIVE_PRE_PROMPT_ERRORS:
        acp_health["disabled"] = True
        acp_health["reason"] = "consecutive_pre_prompt_errors"
    state["compacted"][key] = {
        "lastStepIndex": baseline_step_index,
        "attemptedAt": now,
        "tokensBefore": tokens,
        "channel": "acp",
        "status": "error",
        "detail": f"pre_prompt:{reason}",
    }
    try:
        state_mod.save_state(state, environ)
    except OSError as exc:
        agc_log.get_logger("compact.channels", environ).error(
            "Failed to persist pre_prompt failure state for %s: %s", key, exc
        )
    return TransactionResult(status="error", reason=f"pre_prompt:{reason}")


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
    state["inFlight"] = None
    acp_health = state["channelHealth"]["acp"]
    acp_health["disabled"] = True
    acp_health["reason"] = f"unresolved:{key}:{reason}"
    state["compacted"][key] = {
        "lastStepIndex": baseline_step_index,
        "attemptedAt": now,
        "tokensBefore": tokens,
        "channel": "acp",
        "status": "unresolved",
        "detail": reason,
    }
    try:
        state_mod.save_state(state, environ)
    except OSError as exc:
        agc_log.get_logger("compact.channels", environ).error(
            "Failed to persist unresolved state for %s: %s", key, exc
        )
    return TransactionResult(
        status="unresolved",
        reason=reason,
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
        state["compacted"][key] = {
            "lastStepIndex": baseline_step_index,
            "attemptedAt": ts,
            "tokensBefore": tokens,
            "channel": "acp",
            "status": "pending_manual",
            "detail": eff_reason,
        }
        try:
            persist(state, env)
        except OSError as exc:
            logger.warning("Failed to record pending_manual for %s: %s", key, exc)
        logger.info("Candidate %s reached threshold but channel is pending_manual (%s)", key, eff_reason)
        return TransactionResult(status="pending_manual", reason=eff_reason)

    if eff_status != "acp" or ch_entry is None:
        return TransactionResult(status=eff_status, reason=eff_reason)

    cache = version_cache if version_cache is not None else {}
    agy_bin = cache.get("agy_bin") or discover.discover_agy_bin(env)
    if not agy_bin:
        return TransactionResult(status="unavailable", reason="agy_bin_missing")

    # Phase 1: Atomically persist inFlight(phase="pre_prompt"); abort if persistence fails
    state["inFlight"] = {
        "cid": cid,
        "appDir": app_dir,
        "channel": "acp",
        "baselineLastStepIndex": baseline_step_index,
        "baselineFileSize": baseline_file_size,
        "tokensBefore": tokens,
        "phase": "pre_prompt",
        "startedAt": ts,
    }
    try:
        persist(state, env)
    except OSError as exc:
        state["inFlight"] = None
        logger.error("Failed to persist pre_prompt inFlight for %s; refusing to send: %s", key, exc)
        return TransactionResult(status="error", reason=f"in_flight_persist_failed:{exc}")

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

        # Step 3b: Atomically update inFlight.phase = "prompt_sent" BEFORE writing prompt to stdin
        state["inFlight"]["phase"] = "prompt_sent"
        try:
            persist(state, env)
        except OSError as exc:
            # Did NOT send prompt -> treat as pre_prompt failure (§3.5 #3 & #6)
            force_kill = True
            return _record_pre_prompt_failure(
                state,
                key,
                baseline_step_index,
                tokens,
                f"prompt_sent_persist_failed:{exc}",
                ts,
                env,
            )

        # Step 4: Send session/prompt "/compact" (anything failing from here is prompt_sent -> unresolved!)
        try:
            client.session_prompt_compact(cid, deadline)
        except AcpTimeoutError as exc:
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
    state["compacted"][key] = {
        "lastStepIndex": baseline_step_index,
        "attemptedAt": ts,
        "tokensBefore": tokens,
        "channel": "acp",
        "status": "ok",
        "detail": "checkpoint_verified",
    }
    try:
        persist(state, env)
    except OSError as exc:
        logger.error("Compaction succeeded for %s but failed to save state: %s", key, exc)
    logger.info("Compaction verified for %s (baseline_step=%d, tokens=%d)", key, baseline_step_index, tokens)
    return TransactionResult(
        status="ok",
        reason="checkpoint_verified",
        rejected_server_requests=list(client.rejected_server_requests),
    )
