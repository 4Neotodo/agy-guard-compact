"""Background single-conversation compaction worker spawned by Stop hook.

Supports direct isolated execution:
    python -I -B <plugin_root>\\agc\\compact\\worker.py --job <json-file>

All sys.path bootstrapping, agc.* imports, execution, and cleanup are wrapped inside
fail-open try/except BaseException guards so missing or broken agc packages always exit 0
with no Python traceback on stderr.
"""

from __future__ import annotations

import argparse
import json
import math
import ntpath
import os
import sys
import time
from typing import Any

MIN_SQLITE_IDLE_SEC = 2.0


def _compute_plugin_root() -> str:
    return ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))


def _bootstrap_and_import() -> tuple[str, dict[str, Any]]:
    """Bootstrap plugin root onto sys.path and lazily import agc modules."""
    root = _compute_plugin_root()
    if root and root not in sys.path:
        sys.path.insert(0, root)

    from agc.common import env as agc_env
    from agc.common import log as agc_log
    from agc.compact import (
        channels,
        discover,
        enabled,
        lock as lock_mod,
        state as state_mod,
        store,
        uri,
    )

    return root, {
        "agc_env": agc_env,
        "agc_log": agc_log,
        "channels": channels,
        "discover": discover,
        "enabled": enabled,
        "lock_mod": lock_mod,
        "state_mod": state_mod,
        "store": store,
        "uri": uri,
    }


def _try_log_warning(environ: dict[str, str] | None, msg: str, exc: BaseException) -> None:
    try:
        root = _compute_plugin_root()
        if root and root not in sys.path:
            sys.path.insert(0, root)
        from agc.common import log as agc_log

        agc_log.get_logger("compact.worker", environ).warning(msg, exc)
    except BaseException:
        pass


def _try_close_loggers() -> None:
    try:
        agc_log = sys.modules.get("agc.common.log")
        if agc_log is not None and hasattr(agc_log, "close_loggers"):
            agc_log.close_loggers()
    except BaseException:
        pass


def _claim_job_file(job_path: str) -> str | None:
    """Atomically rename <job>.json -> <job>.json.consumed inside lock; return consumed path or None."""
    if not job_path or not os.path.isfile(job_path):
        return None
    consumed_path = job_path + ".consumed"
    try:
        os.replace(job_path, consumed_path)
    except OSError:
        return None
    return consumed_path


def _load_job(path: str) -> dict[str, Any] | None:
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _has_user_continuation(
    store: Any,
    transcript_path: str,
    baseline_step_index: int,
    baseline_file_size: int,
    baseline_prefix_sha256: str | None = None,
) -> bool:
    """Return True if any USER_INPUT appeared strictly after baseline_step_index (or unreadable/truncated)."""
    delta = store.read_steps_after(
        transcript_path,
        baseline_step_index,
        baseline_file_size,
        baseline_prefix_sha256=baseline_prefix_sha256,
    )
    if not delta.ok:
        return True
    for st in delta.steps:
        if st.get("type") == "USER_INPUT":
            return True
    return False


def _validate_job_fields(
    job: dict[str, Any],
    *,
    store: Any,
    environ: dict[str, str] | None,
    now: float,
    job_ttl_sec: float,
) -> tuple[bool, str, dict[str, Any]]:
    return store.validate_stop_job_snapshot(
        job,
        environ=environ,
        now=now,
        job_ttl_sec=job_ttl_sec,
    )


def run_job(
    job_path: str,
    *,
    environ: dict[str, str] | None = None,
    now_fn=time.time,
    sleep_fn=time.sleep,
) -> int:
    """Execute one Stop job with delay, global lock, TTL & re-verification, and gated ACP transaction."""
    default_root, mods = _bootstrap_and_import()
    agc_env = mods["agc_env"]
    agc_log = mods["agc_log"]
    channels = mods["channels"]
    discover = mods["discover"]
    enabled = mods["enabled"]
    lock_mod = mods["lock_mod"]
    state_mod = mods["state_mod"]
    store = mods["store"]
    uri = mods["uri"]

    env = dict(os.environ) if environ is None else dict(environ)
    logger = agc_log.get_logger("compact.worker", env)

    delay_sec = channels.float_env("AGC_STOP_DELAY_SEC", agc_env.DEFAULT_STOP_DELAY_SEC, env)
    if delay_sec > 0:
        sleep_fn(delay_sec)

    if not job_path or not os.path.isfile(job_path):
        return 0

    with lock_mod.FileLock(environ=env) as fl:
        if not fl.acquired:
            logger.info("Global lock busy; leaving job %s for scan fallback", job_path)
            return 0

        consumed_path = _claim_job_file(job_path)
        if consumed_path is None:
            return 0

        job = _load_job(consumed_path)
        if job is None:
            logger.warning("Invalid job JSON: %s", consumed_path)
            return 0

        try:
            state = state_mod.load_state(env)
            now = now_fn()
            channels.recover_stale_in_flight(state, env, now=now)
        except state_mod.StateCorruptError:
            channels.handle_state_corrupt(env)
            return 0

        if state.get("channelHealth", {}).get("acp", {}).get("disabled") is True:
            logger.info("Worker skipped: ACP channel disabled")
            return 0

        # Validate job fields, canonical store/transcript binding, finite non-future stopTs, and TTL
        job_ttl_sec = channels.float_env("AGC_JOB_TTL_SEC", agc_env.DEFAULT_JOB_TTL_SEC, env)
        valid_job, invalid_reason, parsed = _validate_job_fields(
            job,
            store=store,
            environ=env,
            now=now,
            job_ttl_sec=job_ttl_sec,
        )
        if not valid_job:
            logger.info("Worker rejected job %s (%s)", consumed_path, invalid_reason)
            return 0

        cid = parsed["cid"]
        store_root = parsed["store_root"]
        app_dir = parsed["app_dir"]
        transcript_path = parsed["transcript_path"]
        job_step_idx = parsed["last_step_index"]
        job_file_size = parsed["file_size"]
        stop_ts = parsed["stop_ts"]
        job_prefix_sha = parsed["prefix_sha256"]

        plugin_root = job.get("pluginRoot") if isinstance(job.get("pluginRoot"), str) else default_root
        db_path = ntpath.join(store_root, "conversation_summaries.db")

        try:
            channels_data = state_mod.load_channels(env)
        except state_mod.ChannelsCorruptError:
            logger.error("channels.json corrupt; skipping worker send")
            return 0

        gate_job = {
            "cid": cid,
            "storeRoot": store_root,
            "appDir": app_dir,
            "transcriptPath": transcript_path,
            "lastStepIndex": job_step_idx,
            "fileSize": job_file_size,
            "prefixSha256": job_prefix_sha,
            "stopTs": stop_ts,
            "tokens": parsed["tokens"],
            "pluginRoot": plugin_root,
            "storeChannel": "acp",
            "channel": "acp",
        }
        gate_ctx = {
            "environ": env,
            "state": state,
            "reload_channels": True,
            "plugin_root": plugin_root,
            "db_path": db_path,
            "mode": "stop_job",
            "check_enabled": True,
            "check_sqlite": True,
            "require_ttl": True,
            "expected_target": {
                "cid": cid,
                "appDir": app_dir,
                "channel": "acp",
                "transcriptPath": transcript_path,
                "lastStepIndex": job_step_idx,
                "fileSize": job_file_size,
                "prefixSha256": job_prefix_sha,
                "stopTs": stop_ts,
            },
        }

        gate = channels.final_send_gate(gate_job, gate_ctx, now_fn=now_fn)
        if not gate.ok:
            key = state_mod.make_compacted_key(app_dir, cid)
            if gate.status == "skip_cwd":
                state_mod.set_compacted_record(
                    state,
                    key,
                    {
                        "cid": cid,
                        "appDir": app_dir,
                        "channel": "acp",
                        "status": "skip_cwd",
                        "lastStepIndex": job_step_idx,
                        "attemptedAt": gate.now if gate.now > 0.0 else now,
                        "tokensBefore": gate.tokens or parsed["tokens"],
                        "detail": gate.reason,
                    },
                )
                try:
                    state_mod.save_state(state, env)
                except OSError:
                    pass
                logger.info("Worker skipped %s:%s (skip_cwd)", app_dir, cid)
                return 0
            if gate.status == "pending_manual":
                state_mod.set_compacted_record(
                    state,
                    key,
                    {
                        "cid": cid,
                        "appDir": app_dir,
                        "channel": "acp",
                        "status": "pending_manual",
                        "lastStepIndex": job_step_idx,
                        "attemptedAt": gate.now if gate.now > 0.0 else now,
                        "tokensBefore": gate.tokens or parsed["tokens"],
                        "detail": gate.reason,
                    },
                )
                try:
                    state_mod.save_state(state, env)
                except OSError:
                    pass
                logger.info("Worker pending_manual %s:%s (%s)", app_dir, cid, gate.reason)
                return 0
            logger.info("Worker skipped %s:%s (%s)", app_dir, cid, gate.reason)
            return 0

        bound_target = channels.CompactionTarget(
            cid=gate.cid,
            app_dir=gate.app_dir,
            channel="acp",
            store_root=gate.store_root,
            transcript_path=gate.transcript_path,
            cwd=gate.cwd,
            baseline_step_index=gate.baseline_step_index,
            baseline_file_size=gate.baseline_file_size,
            baseline_prefix_sha256=gate.baseline_prefix_sha256,
            tokens=gate.tokens,
            plugin_root=plugin_root,
            stop_ts=stop_ts,
        )
        gate_ctx["expected_target"] = bound_target
        channels._execute_compaction_transaction(
            state=state,
            target=bound_target,
            environ=env,
            now_fn=now_fn,
            gate_ctx=gate_ctx,
        )
        return 0


class _SilentArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that never writes error text to stderr on malformed CLI arguments."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise ValueError(message)


def main(argv: list[str] | None = None, environ: dict[str, str] | None = None) -> int:
    """CLI entrypoint for worker.py. Fail-open: logs errors if available and always exits 0."""
    try:
        parser = _SilentArgumentParser(prog="agc-worker", add_help=False)
        parser.add_argument("--job", required=True, help="Path to Stop hook job JSON file")
        args = parser.parse_args(argv)
        return run_job(args.job, environ=environ)
    except SystemExit:
        return 0
    except BaseException as exc:
        _try_log_warning(environ, "Worker suppressed unhandled error: %s", exc)
        return 0


if __name__ == "__main__":
    try:
        _rc = main(sys.argv[1:])
    except BaseException:
        _rc = 0
    finally:
        _try_close_loggers()
    raise SystemExit(0 if _rc == 0 else 0)
