"""Background single-conversation compaction worker spawned by Stop hook.

Supports direct isolated execution:
    python -I -B <plugin_root>\\agc\\compact\\worker.py --job <json-file>
"""

from __future__ import annotations

import argparse
import json
import ntpath
import os
import sys
import time
from typing import Any

# Bootstrap package root for `python -I -B <root>\agc\compact\worker.py`
_PLUGIN_ROOT = ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))
if _PLUGIN_ROOT and _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from agc.common import env as agc_env  # noqa: E402
from agc.common import log as agc_log  # noqa: E402
from agc.compact import channels, enabled, lock as lock_mod, state as state_mod, store, uri  # noqa: E402

MIN_SQLITE_IDLE_SEC = 2.0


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


def _has_user_continuation(transcript_path: str, baseline_step_index: int, baseline_file_size: int) -> bool:
    """Return True if any USER_INPUT appeared strictly after baseline_step_index (or unreadable/truncated)."""
    delta = store.read_steps_after(transcript_path, baseline_step_index, baseline_file_size)
    if not delta.ok:
        return True
    for st in delta.steps:
        if st.get("type") == "USER_INPUT":
            return True
    return False


def run_job(
    job_path: str,
    *,
    environ: dict[str, str] | None = None,
    now_fn=time.time,
    sleep_fn=time.sleep,
) -> int:
    """Execute one Stop job with delay, global lock, re-verification, and gated ACP transaction."""
    env = dict(os.environ) if environ is None else dict(environ)
    logger = agc_log.get_logger("compact.worker", env)

    delay_sec = channels.float_env("AGC_STOP_DELAY_SEC", agc_env.DEFAULT_STOP_DELAY_SEC, env)
    if delay_sec > 0:
        sleep_fn(delay_sec)

    if not os.path.isfile(job_path):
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

        channels.recover_stale_in_flight(state, env, now=now_fn())

        if state.get("channelHealth", {}).get("acp", {}).get("disabled") is True:
            logger.info("Worker skipped: ACP channel disabled")
            return 0

        plugin_root = job.get("pluginRoot") if isinstance(job.get("pluginRoot"), str) else _PLUGIN_ROOT
        ok_enabled, en_reason = enabled.is_compact_enabled(plugin_root=plugin_root, environ=env)
        if not ok_enabled:
            logger.info("Worker skipped: compaction disabled (%s)", en_reason)
            return 0

        threshold = agc_env.int_env("AGC_IMMEDIATE_TOKENS", agc_env.DEFAULT_IMMEDIATE_TOKENS, env)
        if threshold <= 0:
            return 0

        cid = str(job.get("cid") or "").strip()
        store_root = str(job.get("storeRoot") or "").strip()
        app_dir = str(job.get("appDir") or "").strip()
        transcript_path = str(job.get("transcriptPath") or "").strip()
        job_step_idx = job.get("lastStepIndex", -1)
        job_file_size = int(job.get("fileSize") or 0)
        if not cid or not store_root or not app_dir or not transcript_path:
            return 0
        if not isinstance(job_step_idx, int) or isinstance(job_step_idx, bool) or job_step_idx < 0:
            return 0

        db_path = ntpath.join(store_root, "conversation_summaries.db")
        row = store.get_conversation_row(db_path, app_dir, store_root, cid, timeout=2.0, environ=env)
        if row is None:
            logger.info("Worker re-verify skipped %s:%s (not attributed IDLE row)", app_dir, cid)
            return 0

        now = now_fn()
        if row.last_modified_ts is None or (now - row.last_modified_ts) < MIN_SQLITE_IDLE_SEC:
            logger.info("Worker re-verify skipped %s:%s (SQLite modified < 2s ago)", app_dir, cid)
            return 0

        archived = store.is_archived(store_root, cid, environ=env)
        if archived is not False:
            logger.info("Worker re-verify skipped %s:%s (archived or unreadable)", app_dir, cid)
            return 0

        if _has_user_continuation(transcript_path, job_step_idx, job_file_size):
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

        cooldown_sec = channels.float_env("AGC_COOLDOWN_SEC", agc_env.DEFAULT_COOLDOWN_SEC, env)
        blocked, block_reason = channels.is_dedup_or_cooldown_blocked(
            state,
            app_dir,
            cid,
            analysis.last_step_index,
            now=now,
            cooldown_sec=cooldown_sec,
        )
        if blocked:
            logger.info("Worker skipped %s:%s (%s)", app_dir, cid, block_reason)
            return 0

        cwd = uri.first_workspace_path(row.workspace_uris)
        if not cwd or not os.path.isdir(cwd):
            key = state_mod.make_compacted_key(app_dir, cid)
            state["compacted"][key] = {
                "lastStepIndex": analysis.last_step_index,
                "attemptedAt": now,
                "tokensBefore": analysis.tokens,
                "channel": "acp",
                "status": "skip_cwd",
                "detail": "invalid_or_missing_workspace_cwd",
            }
            try:
                state_mod.save_state(state, env)
            except OSError:
                pass
            logger.info("Worker skipped %s:%s (skip_cwd)", app_dir, cid)
            return 0

        try:
            channels_data = state_mod.load_channels(env)
        except state_mod.ChannelsCorruptError as exc:
            logger.error("channels.json corrupt; skipping worker send: %s", exc)
            return 0

        channels.execute_compaction_transaction(
            state=state,
            channels_data=channels_data,
            app_dir=app_dir,
            store_channel="acp",
            cid=cid,
            cwd=cwd,
            transcript_path=transcript_path,
            baseline_step_index=analysis.last_step_index,
            baseline_file_size=analysis.file_size,
            tokens=analysis.tokens,
            environ=env,
            now=now,
        )
        return 0


def main(argv: list[str] | None = None, environ: dict[str, str] | None = None) -> int:
    """CLI entrypoint for worker.py. Fail-open: logs errors and always exits 0."""
    parser = argparse.ArgumentParser(prog="agc-worker", add_help=True)
    parser.add_argument("--job", required=True, help="Path to Stop hook job JSON file")
    try:
        args = parser.parse_args(argv)
        return run_job(args.job, environ=environ)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
        return 0 if code == 0 else 0
    except BaseException as exc:
        try:
            agc_log.get_logger("compact.worker", environ).warning(
                "Worker suppressed unhandled error: %s", exc
            )
        except BaseException:
            pass
        return 0


if __name__ == "__main__":
    rc = main(sys.argv[1:])
    agc_log.close_loggers()
    raise SystemExit(rc)
