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
        except state_mod.StateCorruptError:
            channels.handle_state_corrupt(env)
            return 0

        now = now_fn()
        channels.recover_stale_in_flight(state, env, now=now)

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
        ok_enabled, en_reason = enabled.is_compact_enabled(plugin_root=plugin_root, environ=env)
        if not ok_enabled:
            logger.info("Worker skipped: compaction disabled (%s)", en_reason)
            return 0

        threshold = agc_env.int_env("AGC_IMMEDIATE_TOKENS", agc_env.DEFAULT_IMMEDIATE_TOKENS, env)
        if threshold <= 0:
            return 0

        db_path = ntpath.join(store_root, "conversation_summaries.db")
        row = store.get_conversation_row(db_path, app_dir, store_root, cid, timeout=2.0, environ=env)
        if row is None:
            logger.info("Worker re-verify skipped %s:%s (not attributed IDLE row)", app_dir, cid)
            return 0

        if row.last_modified_ts is None or (now - row.last_modified_ts) < MIN_SQLITE_IDLE_SEC:
            logger.info("Worker re-verify skipped %s:%s (SQLite modified < 2s ago)", app_dir, cid)
            return 0

        archived = store.is_archived(store_root, cid, environ=env)
        if archived is not False:
            logger.info("Worker re-verify skipped %s:%s (archived or unreadable)", app_dir, cid)
            return 0

        # F8/F9: Verify transcript matches the exact ORIGINAL Stop job baseline before analysis
        ok_base, base_reason = store.verify_job_matches_transcript(
            transcript_path,
            last_step_index=job_step_idx,
            file_size=job_file_size,
            prefix_sha256=job_prefix_sha,
        )
        if not ok_base:
            logger.info("Worker re-verify skipped %s:%s (baseline mismatch: %s)", app_dir, cid, base_reason)
            return 0

        if _has_user_continuation(store, transcript_path, job_step_idx, job_file_size, job_prefix_sha):
            logger.info("Worker re-verify skipped %s:%s (user continued after stop)", app_dir, cid)
            return 0

        analysis = store.analyze_transcript(transcript_path)
        if not analysis.compactable:
            logger.info(
                "Worker re-verify skipped %s:%s (not compactable: %s)",
                app_dir,
                cid,
                analysis.reason,
            )
            return 0
        if analysis.tokens < threshold:
            return 0

        # F8: NEVER reset baseline to a newer step after analyze_transcript!
        if analysis.last_step_index != job_step_idx or analysis.file_size != job_file_size:
            logger.info(
                "Worker re-verify skipped %s:%s (transcript drifted during analysis from step=%d size=%d to step=%d size=%d)",
                app_dir,
                cid,
                job_step_idx,
                job_file_size,
                analysis.last_step_index,
                analysis.file_size,
            )
            return 0

        ok_base_after, base_after_reason = store.verify_job_matches_transcript(
            transcript_path,
            last_step_index=job_step_idx,
            file_size=job_file_size,
            prefix_sha256=job_prefix_sha,
        )
        if not ok_base_after:
            logger.info(
                "Worker re-verify skipped %s:%s (baseline changed after analysis: %s)",
                app_dir,
                cid,
                base_after_reason,
            )
            return 0

        cooldown_sec = channels.float_env("AGC_COOLDOWN_SEC", agc_env.DEFAULT_COOLDOWN_SEC, env)
        blocked, block_reason = channels.is_dedup_or_cooldown_blocked(
            state,
            app_dir,
            cid,
            job_step_idx,
            now=now,
            cooldown_sec=cooldown_sec,
        )
        if blocked:
            logger.info("Worker skipped %s:%s (%s)", app_dir, cid, block_reason)
            return 0

        cwd = uri.first_workspace_path(row.workspace_uris)
        if not cwd or not os.path.isdir(cwd):
            key = state_mod.make_compacted_key(app_dir, cid)
            state_mod.set_compacted_record(
                state,
                key,
                {
                    "lastStepIndex": job_step_idx,
                    "attemptedAt": now,
                    "tokensBefore": analysis.tokens,
                    "channel": "acp",
                    "status": "skip_cwd",
                    "detail": "invalid_or_missing_workspace_cwd",
                },
            )
            try:
                state_mod.save_state(state, env)
            except OSError:
                pass
            logger.info("Worker skipped %s:%s (skip_cwd)", app_dir, cid)
            return 0

        try:
            channels_data = state_mod.load_channels(env)
        except state_mod.ChannelsCorruptError:
            logger.error("channels.json corrupt; skipping worker send")
            return 0

        def _pre_prompt_recheck() -> tuple[bool, str]:
            ok_re_en, re_en_reason = enabled.is_compact_enabled(plugin_root=plugin_root, environ=env)
            if not ok_re_en:
                return False, f"disabled:{re_en_reason}"
            cur_now = now_fn()
            if (
                not math.isfinite(cur_now)
                or stop_ts > cur_now
                or job_ttl_sec <= 0
                or (cur_now - stop_ts) > job_ttl_sec
            ):
                return False, "job_ttl_expired"
            fresh_row = store.get_conversation_row(
                db_path, app_dir, store_root, cid, timeout=2.0, environ=env
            )
            if fresh_row is None:
                return False, "row_not_idle"
            if (
                fresh_row.last_modified_ts is None
                or (cur_now - fresh_row.last_modified_ts) < MIN_SQLITE_IDLE_SEC
            ):
                return False, "sqlite_too_fresh"
            if store.is_archived(store_root, cid, environ=env) is not False:
                return False, "archived"
            ok_still, still_reason = store.verify_job_matches_transcript(
                transcript_path,
                last_step_index=job_step_idx,
                file_size=job_file_size,
                prefix_sha256=job_prefix_sha,
            )
            if not ok_still:
                return False, f"transcript_changed:{still_reason}"
            re_analysis = store.analyze_transcript(transcript_path)
            if (
                not re_analysis.compactable
                or re_analysis.last_step_index != job_step_idx
                or re_analysis.file_size != job_file_size
                or re_analysis.tokens < threshold
            ):
                return False, "not_compactable"
            return True, "ok"

        channels.execute_compaction_transaction(
            state=state,
            channels_data=channels_data,
            app_dir=app_dir,
            store_channel="acp",
            cid=cid,
            cwd=cwd,
            transcript_path=transcript_path,
            baseline_step_index=job_step_idx,
            baseline_file_size=job_file_size,
            baseline_prefix_sha256=job_prefix_sha,
            tokens=analysis.tokens,
            environ=env,
            now=now,
            pre_prompt_recheck=_pre_prompt_recheck,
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
