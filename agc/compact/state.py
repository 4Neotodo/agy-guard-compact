"""State and channels.json persistence with atomic replace, retry, and safe pruning."""

from __future__ import annotations

import errno
import json
import math
import ntpath
import os
import secrets
import time
from typing import Any, Callable

from agc.common import env as agc_env
from agc.compact import discover, store

STATE_VERSION = 2
CHANNELS_VERSION = 1
MAX_COMPACTED_ENTRIES = 200
MAX_DEDUP_STEP_HISTORY = 32
REPLACE_MAX_RETRIES = 5
REPLACE_RETRY_DELAY_SEC = 0.2

_DEDUP_PERSIST_STATUSES = frozenset({"ok", "unresolved", "resolved", "error"})
_PROTECTED_OVERWRITE_STATUSES = frozenset({"ok", "unresolved", "resolved"})
_NON_CRITICAL_STATUSES = frozenset({"pending_manual", "skip_cwd"})
VALID_COMPACTED_STATUSES = _DEDUP_PERSIST_STATUSES | _NON_CRITICAL_STATUSES
VALID_DEDUP_STATUSES = _DEDUP_PERSIST_STATUSES


class StateCorruptError(RuntimeError):
    """Raised when state.json exists but cannot be parsed or fails schema validation."""


class ChannelsCorruptError(RuntimeError):
    """Raised when channels.json exists but cannot be parsed or fails schema validation."""


def state_file_path(environ: dict[str, str] | None = None) -> str:
    return ntpath.join(agc_env.state_dir(environ), "state.json")


def channels_file_path(environ: dict[str, str] | None = None) -> str:
    return ntpath.join(agc_env.state_dir(environ), "channels.json")


def jobs_dir_path(environ: dict[str, str] | None = None) -> str:
    return ntpath.join(agc_env.state_dir(environ), "jobs")


def default_state() -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "compacted": {},
        "dedup": {},
        "inFlight": None,
        "channelHealth": {
            "acp": {
                "consecutiveErrors": 0,
                "disabled": False,
                "reason": "",
            }
        },
    }


def default_channels() -> dict[str, Any]:
    return {
        "version": CHANNELS_VERSION,
        "channels": {},
        "baselines": {},
    }


def make_compacted_key(app_dir: str, cid: str) -> str:
    prefix = app_dir if app_dir else "none"
    return f"{prefix}:{cid}"


def _is_retryable_replace_error(exc: OSError) -> bool:
    winerr = getattr(exc, "winerror", None)
    if winerr in (5, 32):
        return True
    if isinstance(exc, PermissionError):
        return True
    return exc.errno in (errno.EACCES, errno.EPERM)


def atomic_write_json(
    target_path: str,
    payload: dict[str, Any],
    *,
    environ: dict[str, str] | None = None,
    max_retries: int = REPLACE_MAX_RETRIES,
    retry_delay_sec: float = REPLACE_RETRY_DELAY_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    replace_fn: Callable[[str, str], None] = os.replace,
) -> None:
    """Atomically write JSON to target_path via a unique sibling temp file and os.replace."""
    agc_env.assert_not_real_root(target_path, environ)
    parent = ntpath.dirname(target_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    base = ntpath.basename(target_path)
    tmp_name = f"{base}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path = ntpath.join(parent, tmp_name) if parent else tmp_name

    serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(serialized)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass

        attempts = max(1, int(max_retries))
        for attempt in range(attempts):
            try:
                replace_fn(tmp_path, target_path)
                return
            except OSError as exc:
                if _is_retryable_replace_error(exc) and attempt < attempts - 1:
                    sleep_fn(retry_delay_sec)
                    continue
                raise
    except BaseException:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _is_strict_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _is_finite_positive_number(val: Any) -> bool:
    return _is_finite_number(val) and float(val) > 0.0


def parse_record_key(key: Any) -> tuple[str, str]:
    """Validate and split a canonical '<appDir>:<cid>' record key."""
    if not isinstance(key, str) or not key or key.strip() != key:
        raise StateCorruptError(f"state.json contains invalid record key: {key!r}")
    parts = key.split(":")
    if len(parts) != 2:
        raise StateCorruptError(f"state.json record key must have '<appDir>:<cid>' format: {key!r}")
    app_dir, cid = parts
    if (
        not app_dir
        or app_dir.strip() != app_dir
        or app_dir not in discover.STANDARD_APP_DIRS
    ):
        raise StateCorruptError(f"state.json record key has invalid appDir: {key!r}")
    if not store.is_valid_conversation_id(cid):
        raise StateCorruptError(f"state.json record key has invalid conversation id: {key!r}")
    return app_dir, cid


def validate_record_entry(
    key: Any,
    rec: Any,
    *,
    table_name: str,
) -> tuple[str, str]:
    """Single authoritative validator for every record in compacted and dedup tables (all statuses)."""
    key_app_dir, key_cid = parse_record_key(key)
    if not isinstance(rec, dict):
        raise StateCorruptError(f"state.json '{table_name}[{key}]' must be an object")

    valid_statuses = (
        VALID_DEDUP_STATUSES if table_name == "dedup" else VALID_COMPACTED_STATUSES
    )

    rec_cid = rec.get("cid")
    if not store.is_valid_conversation_id(rec_cid) or rec_cid != key_cid:
        raise StateCorruptError(
            f"state.json '{table_name}[{key}].cid' is missing, invalid, or mismatches key"
        )

    rec_app_dir = rec.get("appDir")
    if (
        not isinstance(rec_app_dir, str)
        or rec_app_dir.strip() != rec_app_dir
        or rec_app_dir not in discover.STANDARD_APP_DIRS
        or rec_app_dir != key_app_dir
    ):
        raise StateCorruptError(
            f"state.json '{table_name}[{key}].appDir' is missing, invalid, or mismatches key"
        )

    channel = rec.get("channel")
    if not isinstance(channel, str) or not channel.strip() or channel.strip() != channel:
        raise StateCorruptError(
            f"state.json '{table_name}[{key}].channel' is required and must be a non-empty string"
        )

    status = rec.get("status")
    if not isinstance(status, str) or status not in valid_statuses:
        raise StateCorruptError(f"state.json '{table_name}[{key}].status' is invalid: {status!r}")

    if "lastStepIndex" not in rec or not _is_strict_nonneg_int(rec["lastStepIndex"]):
        raise StateCorruptError(
            f"state.json '{table_name}[{key}].lastStepIndex' is required and must be a non-negative int"
        )

    if "maxCompletedStepIndex" in rec:
        if not _is_strict_nonneg_int(rec["maxCompletedStepIndex"]):
            raise StateCorruptError(
                f"state.json '{table_name}[{key}].maxCompletedStepIndex' must be a non-negative int"
            )

    if "completedSteps" in rec:
        steps = rec["completedSteps"]
        if not isinstance(steps, list):
            raise StateCorruptError(f"state.json '{table_name}[{key}].completedSteps' must be a list")
        for item in steps:
            if not _is_strict_nonneg_int(item):
                raise StateCorruptError(
                    f"state.json '{table_name}[{key}].completedSteps' contains non-int step: {item!r}"
                )

    if table_name == "dedup" and status in ("ok", "resolved"):
        if "maxCompletedStepIndex" not in rec:
            raise StateCorruptError(
                f"state.json 'dedup[{key}]' with status={status!r} missing required 'maxCompletedStepIndex'"
            )
        steps = rec.get("completedSteps")
        if not isinstance(steps, list) or not steps:
            raise StateCorruptError(
                f"state.json 'dedup[{key}]' with status={status!r} requires non-empty 'completedSteps'"
            )

    if "attemptedAt" not in rec or not _is_finite_positive_number(rec["attemptedAt"]):
        raise StateCorruptError(
            f"state.json '{table_name}[{key}].attemptedAt' is required and must be a finite positive number"
        )

    for ts_field in ("finishedAt", "resolvedAt"):
        if ts_field in rec and rec[ts_field] is not None:
            if not _is_finite_positive_number(rec[ts_field]):
                raise StateCorruptError(
                    f"state.json '{table_name}[{key}].{ts_field}' must be a finite positive number or null"
                )

    if "tokensBefore" in rec and rec["tokensBefore"] is not None:
        if not _is_strict_nonneg_int(rec["tokensBefore"]):
            raise StateCorruptError(
                f"state.json '{table_name}[{key}].tokensBefore' must be a non-negative int"
            )

    if "detail" in rec and rec["detail"] is not None and not isinstance(rec["detail"], str):
        raise StateCorruptError(f"state.json '{table_name}[{key}].detail' must be a string")

    return key_app_dir, key_cid


_validate_record_entry = validate_record_entry


def validate_in_flight(in_flight: Any) -> None:
    if in_flight is None:
        return
    if not isinstance(in_flight, dict):
        raise StateCorruptError("state.json 'inFlight' must be null or an object")
    cid = in_flight.get("cid")
    if not store.is_valid_conversation_id(cid):
        raise StateCorruptError("state.json 'inFlight.cid' must be a valid single-segment conversation id")
    app_dir = in_flight.get("appDir")
    if (
        not isinstance(app_dir, str)
        or not app_dir.strip()
        or app_dir.strip() != app_dir
        or app_dir not in discover.STANDARD_APP_DIRS
    ):
        raise StateCorruptError("state.json 'inFlight.appDir' must be a valid non-empty appDir")
    channel = in_flight.get("channel")
    if not isinstance(channel, str) or not channel.strip() or channel.strip() != channel:
        raise StateCorruptError("state.json 'inFlight.channel' must be a non-empty string")
    phase = in_flight.get("phase")
    if not isinstance(phase, str) or phase not in ("pre_prompt", "prompt_sent"):
        raise StateCorruptError("state.json 'inFlight.phase' must be 'pre_prompt' or 'prompt_sent'")
    if "baselineLastStepIndex" not in in_flight or not _is_strict_nonneg_int(
        in_flight["baselineLastStepIndex"]
    ):
        raise StateCorruptError(
            "state.json 'inFlight.baselineLastStepIndex' is required and must be a non-negative int"
        )
    if "startedAt" not in in_flight or not _is_finite_positive_number(in_flight["startedAt"]):
        raise StateCorruptError(
            "state.json 'inFlight.startedAt' is required and must be a finite positive number"
        )
    if "baselineFileSize" in in_flight and not _is_strict_nonneg_int(in_flight["baselineFileSize"]):
        raise StateCorruptError("state.json 'inFlight.baselineFileSize' must be a non-negative int")
    if "baselinePrefixSha256" in in_flight and in_flight["baselinePrefixSha256"] is not None:
        if not store.is_valid_sha256_hex(in_flight["baselinePrefixSha256"]):
            raise StateCorruptError("state.json 'inFlight.baselinePrefixSha256' must be a valid sha256 hex")
    if "tokensBefore" in in_flight and in_flight["tokensBefore"] is not None:
        if not _is_strict_nonneg_int(in_flight["tokensBefore"]):
            raise StateCorruptError("state.json 'inFlight.tokensBefore' must be a non-negative int")


_validate_in_flight = validate_in_flight


def validate_state_schema(data: Any, *, mutate_defaults: bool = False) -> dict[str, Any]:
    """Single authoritative schema validator for state.json (compacted, dedup, inFlight, channelHealth)."""
    if not isinstance(data, dict):
        raise StateCorruptError("state.json top-level value must be a JSON object")
    ver = data.get("version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver != STATE_VERSION:
        raise StateCorruptError(f"Unsupported state.json version: {ver!r}")
    compacted = data.get("compacted")
    if not isinstance(compacted, dict):
        raise StateCorruptError("state.json 'compacted' must be an object")

    validate_in_flight(data.get("inFlight"))

    if "dedup" not in data:
        dedup: dict[str, Any] = {}
        if mutate_defaults:
            data["dedup"] = dedup
    else:
        dedup_raw = data.get("dedup")
        if not isinstance(dedup_raw, dict):
            raise StateCorruptError("state.json 'dedup' must be an object")
        dedup = dedup_raw

    for k, rec in compacted.items():
        validate_record_entry(k, rec, table_name="compacted")

    for k, rec in dedup.items():
        validate_record_entry(k, rec, table_name="dedup")

    # Strict channelHealth validation: missing, non-dict, empty, or missing acp/disabled
    # MUST be treated as state corruption (never auto-populated as disabled=False!).
    if "channelHealth" not in data:
        raise StateCorruptError("state.json missing required 'channelHealth'")
    channel_health = data.get("channelHealth")
    if not isinstance(channel_health, dict) or not channel_health:
        raise StateCorruptError("state.json 'channelHealth' must be a non-empty object")

    if "acp" not in channel_health:
        raise StateCorruptError("state.json 'channelHealth' missing required 'acp' entry")
    acp = channel_health.get("acp")
    if not isinstance(acp, dict):
        raise StateCorruptError("state.json 'channelHealth.acp' must be an object")

    if "disabled" not in acp or not isinstance(acp.get("disabled"), bool):
        raise StateCorruptError("state.json 'channelHealth.acp.disabled' must be a boolean")
    if "consecutiveErrors" not in acp:
        raise StateCorruptError("state.json 'channelHealth.acp.consecutiveErrors' is required")
    consec = acp.get("consecutiveErrors")
    if not isinstance(consec, int) or isinstance(consec, bool) or consec < 0:
        raise StateCorruptError("state.json 'channelHealth.acp.consecutiveErrors' must be a non-negative int")
    if "reason" in acp and not isinstance(acp.get("reason"), str):
        raise StateCorruptError("state.json 'channelHealth.acp.reason' must be a string")
    if mutate_defaults:
        acp.setdefault("reason", "")

    if "resetAt" in data and data["resetAt"] is not None:
        if not _is_finite_positive_number(data["resetAt"]):
            raise StateCorruptError("state.json 'resetAt' must be a finite positive number or null")

    return data


_validate_state_schema = validate_state_schema


def _extract_valid_step(val: Any) -> int | None:
    if _is_strict_nonneg_int(val):
        return val
    return None


def _extract_valid_ts(val: Any) -> float | None:
    if _is_finite_positive_number(val):
        return float(val)
    return None


def update_dedup_entry(
    state: dict[str, Any],
    key: str,
    *,
    status: str,
    last_step_index: int | None,
    attempted_at: float | None,
    channel: str = "acp",
) -> None:
    """Persist dedup high-water mark and cooldown metadata independently of compacted pruning."""
    if status not in _DEDUP_PERSIST_STATUSES:
        return
    app_dir, cid = parse_record_key(key)
    dedup = state.get("dedup")
    if not isinstance(dedup, dict):
        dedup = {}
        state["dedup"] = dedup

    existing = dedup.get(key)
    entry: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}

    steps_raw = entry.get("completedSteps")
    completed_steps: list[int] = []
    if isinstance(steps_raw, list):
        for s in steps_raw:
            sv = _extract_valid_step(s)
            if sv is not None and sv not in completed_steps:
                completed_steps.append(sv)

    prev_status = entry.get("status")
    max_completed = _extract_valid_step(entry.get("maxCompletedStepIndex"))
    for sv in completed_steps:
        max_completed = sv if max_completed is None else max(max_completed, sv)
    prev_step = _extract_valid_step(entry.get("lastStepIndex"))
    if prev_status in ("ok", "resolved") and prev_step is not None:
        max_completed = prev_step if max_completed is None else max(max_completed, prev_step)

    step_val = _extract_valid_step(last_step_index)
    ts_val = _extract_valid_ts(attempted_at)
    prev_ts = _extract_valid_ts(entry.get("attemptedAt"))

    if status in ("ok", "resolved") and step_val is not None:
        max_completed = step_val if max_completed is None else max(max_completed, step_val)
        if step_val not in completed_steps:
            completed_steps.append(step_val)
            if len(completed_steps) > MAX_DEDUP_STEP_HISTORY:
                completed_steps = completed_steps[-MAX_DEDUP_STEP_HISTORY:]

    entry["cid"] = cid
    entry["appDir"] = app_dir
    if isinstance(channel, str) and channel.strip():
        entry["channel"] = channel.strip()
    elif not isinstance(entry.get("channel"), str) or not str(entry.get("channel")).strip():
        entry["channel"] = "acp"

    # Preserve stronger terminal states and never regress attemptedAt backwards
    if status == "unresolved":
        entry["status"] = "unresolved"
    elif status == "resolved":
        entry["status"] = "resolved"
    elif status == "ok":
        if prev_status != "unresolved":
            entry["status"] = "ok"
    elif status == "error":
        if prev_status not in ("unresolved", "ok", "resolved"):
            entry["status"] = "error"

    if step_val is not None:
        if (
            status in ("ok", "unresolved", "resolved")
            or prev_status == "error"
            or entry.get("lastStepIndex") is None
        ):
            entry["lastStepIndex"] = step_val

    if max_completed is not None:
        entry["maxCompletedStepIndex"] = max_completed

    if ts_val is not None:
        if prev_ts is None or ts_val >= prev_ts:
            entry["attemptedAt"] = ts_val

    if completed_steps:
        entry["completedSteps"] = completed_steps

    validate_record_entry(key, entry, table_name="dedup")
    dedup[key] = entry


def sync_dedup_from_compacted(state: dict[str, Any]) -> dict[str, Any]:
    """Ensure every ok/unresolved/resolved/error entry in compacted is mirrored into state['dedup']."""
    compacted = state.get("compacted")
    if not isinstance(compacted, dict):
        return state
    for key, rec in compacted.items():
        if not isinstance(rec, dict):
            continue
        st = rec.get("status")
        if isinstance(st, str) and st in _DEDUP_PERSIST_STATUSES:
            rec_channel = rec.get("channel")
            update_dedup_entry(
                state,
                key,
                status=st,
                last_step_index=_extract_valid_step(rec.get("lastStepIndex")),
                attempted_at=_extract_valid_ts(rec.get("attemptedAt")),
                channel=rec_channel if isinstance(rec_channel, str) and rec_channel.strip() else "acp",
            )
    return state


def set_compacted_record(
    state: dict[str, Any],
    key: str,
    record: dict[str, Any],
) -> bool:
    """Safely store a canonical compacted record without letting pending_manual/skip_cwd overwrite terminal entries."""
    app_dir, cid = parse_record_key(key)
    if not isinstance(record, dict):
        raise StateCorruptError(f"compacted record for {key!r} must be an object")

    norm_rec = dict(record)
    if "cid" in norm_rec and norm_rec["cid"] != cid:
        raise StateCorruptError(f"compacted record cid={norm_rec['cid']!r} mismatches key {key!r}")
    if "appDir" in norm_rec and norm_rec["appDir"] != app_dir:
        raise StateCorruptError(f"compacted record appDir={norm_rec['appDir']!r} mismatches key {key!r}")
    norm_rec["cid"] = cid
    norm_rec["appDir"] = app_dir
    validate_record_entry(key, norm_rec, table_name="compacted")

    compacted = state.setdefault("compacted", {})
    new_status = str(norm_rec.get("status") or "")
    existing = compacted.get(key)
    if (
        new_status in _NON_CRITICAL_STATUSES
        and isinstance(existing, dict)
        and existing.get("status") in _PROTECTED_OVERWRITE_STATUSES
    ):
        sync_dedup_from_compacted(state)
        return False

    compacted[key] = norm_rec
    if new_status in _DEDUP_PERSIST_STATUSES:
        update_dedup_entry(
            state,
            key,
            status=new_status,
            last_step_index=norm_rec["lastStepIndex"],
            attempted_at=norm_rec["attemptedAt"],
            channel=norm_rec["channel"],
        )
    return True


def _prune_tier(rec: Any) -> int:
    """Return pruning priority tier (lower tier is pruned first)."""
    if not isinstance(rec, dict):
        return 0
    status = rec.get("status")
    if status in _NON_CRITICAL_STATUSES:
        return 0
    if status == "error":
        return 1
    if status in ("ok", "resolved"):
        return 2
    return 0


def load_state(environ: dict[str, str] | None = None) -> dict[str, Any]:
    """Load state.json; return fresh v2 state if absent; raise StateCorruptError if corrupt."""
    path = state_file_path(environ)
    if not os.path.exists(path):
        return default_state()
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            raw = json.load(f)
    except (OSError, ValueError) as exc:
        raise StateCorruptError(f"Failed to read/parse state.json: {exc}") from exc
    return validate_state_schema(raw, mutate_defaults=True)


def prune_state(
    state: dict[str, Any],
    max_entries: int = MAX_COMPACTED_ENTRIES,
) -> dict[str, Any]:
    """Prune compacted records to <= max_entries while preserving dedup, inFlight, unresolved, and prioritizing ok/resolved."""
    sync_dedup_from_compacted(state)
    compacted = state.get("compacted")
    if not isinstance(compacted, dict) or len(compacted) <= max_entries:
        return state

    protected_keys: set[str] = set()
    in_flight = state.get("inFlight")
    if isinstance(in_flight, dict):
        inf_cid = in_flight.get("cid")
        inf_app = in_flight.get("appDir", "")
        if isinstance(inf_cid, str) and inf_cid:
            protected_keys.add(make_compacted_key(str(inf_app), inf_cid))

    prunable: list[tuple[int, float, str]] = []
    for key, rec in compacted.items():
        if key in protected_keys:
            continue
        if isinstance(rec, dict) and rec.get("status") == "unresolved":
            protected_keys.add(key)
            continue
        ts = 0.0
        if isinstance(rec, dict):
            raw_ts = rec.get("attemptedAt")
            if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
                ts = float(raw_ts)
        prunable.append((_prune_tier(rec), ts, key))

    to_drop = len(compacted) - max_entries
    if to_drop <= 0 or not prunable:
        return state

    prunable.sort(key=lambda item: (item[0], item[1], item[2]))
    for _, _, key in prunable[:to_drop]:
        compacted.pop(key, None)

    return state


def save_state(
    state: dict[str, Any],
    environ: dict[str, str] | None = None,
    *,
    max_entries: int = MAX_COMPACTED_ENTRIES,
    max_retries: int = REPLACE_MAX_RETRIES,
    retry_delay_sec: float = REPLACE_RETRY_DELAY_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    replace_fn: Callable[[str, str], None] = os.replace,
) -> None:
    """Prune and atomically persist state.json."""
    validate_state_schema(state, mutate_defaults=True)
    prune_state(state, max_entries=max_entries)
    atomic_write_json(
        state_file_path(environ),
        state,
        environ=environ,
        max_retries=max_retries,
        retry_delay_sec=retry_delay_sec,
        sleep_fn=sleep_fn,
        replace_fn=replace_fn,
    )


def load_channels(environ: dict[str, str] | None = None) -> dict[str, Any]:
    """Load channels.json; return empty factory default if absent; raise ChannelsCorruptError if corrupt."""
    path = channels_file_path(environ)
    if not os.path.exists(path):
        return default_channels()
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            raw = json.load(f)
    except (OSError, ValueError) as exc:
        raise ChannelsCorruptError(f"Failed to read/parse channels.json: {exc}") from exc
    if not isinstance(raw, dict):
        raise ChannelsCorruptError("channels.json top-level must be an object")
    channels = raw.get("channels")
    if channels is None:
        raw["channels"] = {}
    elif not isinstance(channels, dict):
        raise ChannelsCorruptError("channels.json 'channels' must be an object")
    baselines = raw.get("baselines")
    if baselines is None:
        raw["baselines"] = {}
    elif not isinstance(baselines, dict):
        raise ChannelsCorruptError("channels.json 'baselines' must be an object")
    if "resetAt" in raw and raw["resetAt"] is not None:
        if not _is_finite_positive_number(raw["resetAt"]):
            raise ChannelsCorruptError("channels.json 'resetAt' must be a finite positive number or null")
    raw.setdefault("version", CHANNELS_VERSION)
    return raw


def save_channels(
    data: dict[str, Any],
    environ: dict[str, str] | None = None,
    *,
    max_retries: int = REPLACE_MAX_RETRIES,
    retry_delay_sec: float = REPLACE_RETRY_DELAY_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    replace_fn: Callable[[str, str], None] = os.replace,
) -> None:
    """Atomically persist channels.json."""
    atomic_write_json(
        channels_file_path(environ),
        data,
        environ=environ,
        max_retries=max_retries,
        retry_delay_sec=retry_delay_sec,
        sleep_fn=sleep_fn,
        replace_fn=replace_fn,
    )
