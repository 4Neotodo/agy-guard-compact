"""State and channels.json persistence with atomic replace, retry, and safe pruning."""

from __future__ import annotations

import errno
import json
import ntpath
import os
import secrets
import time
from typing import Any, Callable

from agc.common import env as agc_env

STATE_VERSION = 2
CHANNELS_VERSION = 1
MAX_COMPACTED_ENTRIES = 200
REPLACE_MAX_RETRIES = 5
REPLACE_RETRY_DELAY_SEC = 0.2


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


def _validate_state_schema(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise StateCorruptError("state.json top-level value must be a JSON object")
    if data.get("version") != STATE_VERSION:
        raise StateCorruptError(f"Unsupported state.json version: {data.get('version')!r}")
    compacted = data.get("compacted")
    if not isinstance(compacted, dict):
        raise StateCorruptError("state.json 'compacted' must be an object")
    in_flight = data.get("inFlight")
    if in_flight is not None and not isinstance(in_flight, dict):
        raise StateCorruptError("state.json 'inFlight' must be null or an object")
    channel_health = data.get("channelHealth")
    if not isinstance(channel_health, dict):
        raise StateCorruptError("state.json 'channelHealth' must be an object")

    acp = channel_health.get("acp")
    if acp is None:
        channel_health["acp"] = {"consecutiveErrors": 0, "disabled": False, "reason": ""}
    elif not isinstance(acp, dict):
        raise StateCorruptError("state.json 'channelHealth.acp' must be an object")
    else:
        if not isinstance(acp.get("consecutiveErrors", 0), int) or isinstance(
            acp.get("consecutiveErrors", 0), bool
        ):
            raise StateCorruptError("state.json 'channelHealth.acp.consecutiveErrors' must be int")
        if not isinstance(acp.get("disabled", False), bool):
            raise StateCorruptError("state.json 'channelHealth.acp.disabled' must be bool")
        acp.setdefault("consecutiveErrors", 0)
        acp.setdefault("disabled", False)
        acp.setdefault("reason", "")

    return data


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
    return _validate_state_schema(raw)


def prune_state(
    state: dict[str, Any],
    max_entries: int = MAX_COMPACTED_ENTRIES,
) -> dict[str, Any]:
    """Prune compacted records to <= max_entries while preserving inFlight, unresolved, and channelHealth."""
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

    prunable: list[tuple[float, str]] = []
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
        prunable.append((ts, key))

    to_drop = len(compacted) - max_entries
    if to_drop <= 0 or not prunable:
        return state

    prunable.sort(key=lambda item: (item[0], item[1]))
    for _, key in prunable[:to_drop]:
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
    _validate_state_schema(state)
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
