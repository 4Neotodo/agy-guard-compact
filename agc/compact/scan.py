"""Scheduled idle & Stop-job fallback compaction scanner."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import ntpath
import os
import time
from typing import Any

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

FALLBACK_MIN_IDLE_SEC = 30.0
MIN_SQLITE_IDLE_SEC = 2.0


@dataclass(frozen=True)
class PendingJob:
    path: str
    cid: str
    app_dir: str
    last_step_index: int
    file_size: int
    stop_ts: float
    tokens: int


def _default_plugin_root() -> str:
    return ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))


def _scan_and_clean_jobs(
    environ: dict[str, str],
    *,
    now: float,
    job_ttl_sec: float,
) -> dict[tuple[str, str, int], PendingJob]:
    """Cleanup expired jobs and return valid unconsumed Stop jobs keyed by (appDir, cid, lastStepIndex)."""
    jobs_dir = state_mod.jobs_dir_path(environ)
    if not os.path.isdir(jobs_dir):
        return {}

    valid_jobs: dict[tuple[str, str, int], PendingJob] = {}
    try:
        entries = os.listdir(jobs_dir)
    except OSError:
        return {}

    for name in entries:
        full_path = ntpath.join(jobs_dir, name)
        if not os.path.isfile(full_path):
            continue

        if name.endswith(".consumed"):
            try:
                age = now - os.path.getmtime(full_path)
                if age > max(job_ttl_sec, 60.0):
                    os.unlink(full_path)
            except OSError:
                pass
            continue

        if not name.endswith(".json"):
            continue

        try:
            with open(full_path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
        except (OSError, ValueError):
            try:
                if now - os.path.getmtime(full_path) > job_ttl_sec:
                    os.unlink(full_path)
            except OSError:
                pass
            continue

        if not isinstance(data, dict):
            try:
                os.unlink(full_path)
            except OSError:
                pass
            continue

        stop_ts_raw = data.get("stopTs")
        if isinstance(stop_ts_raw, (int, float)) and not isinstance(stop_ts_raw, bool):
            stop_ts = float(stop_ts_raw)
        else:
            try:
                stop_ts = os.path.getmtime(full_path)
            except OSError:
                continue

        age = now - stop_ts
        if age > job_ttl_sec:
            try:
                os.unlink(full_path)
            except OSError:
                pass
            continue

        cid = str(data.get("cid") or "").strip()
        app_dir = str(data.get("appDir") or "").strip()
        step_idx = data.get("lastStepIndex", -1)
        if not cid or not app_dir or not isinstance(step_idx, int) or isinstance(step_idx, bool) or step_idx < 0:
            continue

        job = PendingJob(
            path=full_path,
            cid=cid,
            app_dir=app_dir,
            last_step_index=step_idx,
            file_size=int(data.get("fileSize") or 0),
            stop_ts=stop_ts,
            tokens=int(data.get("tokens") or 0),
        )
        key = (app_dir, cid, step_idx)
        prev = valid_jobs.get(key)
        if prev is None or job.stop_ts > prev.stop_ts:
            valid_jobs[key] = job

    return valid_jobs


def _claim_job(job: PendingJob) -> bool:
    if not os.path.isfile(job.path):
        return False
    try:
        os.replace(job.path, job.path + ".consumed")
        return True
    except OSError:
        return False


def _has_user_continuation(transcript_path: str, baseline_step_index: int, baseline_file_size: int) -> bool:
    delta = store.read_steps_after(transcript_path, baseline_step_index, baseline_file_size)
    if not delta.ok:
        return True
    return any(st.get("type") == "USER_INPUT" for st in delta.steps)


def run_scan(
    *,
    environ: dict[str, str] | None = None,
    plugin_root: str | None = None,
    dry_run: bool = False,
    now_fn=time.time,
) -> int:
    """Execute one scan pass across discovered stores (Branches (a) idle & (b) Stop-job fallback)."""
    env = dict(os.environ) if environ is None else dict(environ)
    root = plugin_root or _default_plugin_root()
    logger = agc_log.get_logger("compact.scan", env)

    with lock_mod.FileLock(environ=env) as fl:
        if not fl.acquired:
            logger.info("Global lock busy; skipping scan round")
            return 0

        ok_enabled, en_reason = enabled.is_compact_enabled(plugin_root=root, environ=env)
        if not ok_enabled:
            logger.info("Scan skipped: compaction disabled (%s)", en_reason)
            return 0

        try:
            state = state_mod.load_state(env)
        except state_mod.StateCorruptError:
            channels.handle_state_corrupt(env)
            return 0

        now = now_fn()
        channels.recover_stale_in_flight(state, env, now=now)

        idle_tokens = agc_env.int_env("AGC_IDLE_TOKENS", agc_env.DEFAULT_IDLE_TOKENS, env)
        idle_min_sec = channels.float_env("AGC_IDLE_MIN_SEC", agc_env.DEFAULT_IDLE_MIN_SEC, env)
        idle_max_sec = channels.float_env("AGC_IDLE_MAX_SEC", agc_env.DEFAULT_IDLE_MAX_SEC, env)
        immediate_tokens = agc_env.int_env(
            "AGC_IMMEDIATE_TOKENS", agc_env.DEFAULT_IMMEDIATE_TOKENS, env
        )
        job_ttl_sec = channels.float_env("AGC_JOB_TTL_SEC", agc_env.DEFAULT_JOB_TTL_SEC, env)

        valid_jobs = _scan_and_clean_jobs(env, now=now, job_ttl_sec=job_ttl_sec)

        if idle_tokens <= 0 and immediate_tokens <= 0:
            return 0

        try:
            channels_data = state_mod.load_channels(env)
        except state_mod.ChannelsCorruptError as exc:
            logger.error("channels.json corrupt; skipping scan round: %s", exc)
            return 0

        stores = discover.discover_stores(env)
        rows = store.query_all_stores(stores, timeout=2.0, environ=env)
        version_cache: dict[str, str | None] = {}

        for cand in rows:
            if cand.last_modified_ts is None:
                continue
            now_cand = now_fn()
            idle_sec = now_cand - cand.last_modified_ts
            if idle_sec < MIN_SQLITE_IDLE_SEC:
                continue

            tx_path = store.transcript_path_for(cand.store_root, cand.conversation_id)
            initial_analysis = store.analyze_transcript(tx_path)
            if not initial_analysis.compactable:
                continue

            # Branch (a): idle threshold
            branch_a = (
                idle_tokens > 0
                and initial_analysis.tokens >= idle_tokens
                and idle_sec >= idle_min_sec
                and (idle_max_sec <= 0 or idle_sec <= idle_max_sec)
            )

            # Branch (b): Stop-job fallback (ONLY when immediate_tokens > 0 and valid matching job exists)
            matched_job: PendingJob | None = None
            branch_b = False
            if immediate_tokens > 0 and idle_sec >= FALLBACK_MIN_IDLE_SEC:
                job_key = (cand.app_dir, cand.conversation_id, initial_analysis.last_step_index)
                job_cand = valid_jobs.get(job_key)
                if (
                    job_cand is not None
                    and (now_cand - job_cand.stop_ts) <= job_ttl_sec
                    and initial_analysis.tokens >= immediate_tokens
                ):
                    matched_job = job_cand
                    branch_b = True

            if not branch_a and not branch_b:
                continue

            # Per-candidate re-verification inside lock right before sending (§3.2, §3.3)
            ok_re_en, re_en_reason = enabled.is_compact_enabled(plugin_root=root, environ=env)
            if not ok_re_en:
                logger.info("Scan stopped mid-batch: disabled (%s)", re_en_reason)
                return 0

            if state.get("channelHealth", {}).get("acp", {}).get("disabled") is True:
                logger.info("Scan stopped mid-batch: ACP channel disabled")
                return 0

            fresh_row = store.get_conversation_row(
                cand.db_path,
                cand.app_dir,
                cand.store_root,
                cand.conversation_id,
                channel=cand.channel,
                timeout=2.0,
                environ=env,
            )
            if fresh_row is None or fresh_row.last_modified_ts is None:
                continue

            now_send = now_fn()
            fresh_idle = now_send - fresh_row.last_modified_ts
            if fresh_idle < MIN_SQLITE_IDLE_SEC:
                continue

            archived = store.is_archived(fresh_row.store_root, fresh_row.conversation_id, environ=env)
            if archived is not False:
                continue

            fresh_analysis = store.analyze_transcript(tx_path)
            if not fresh_analysis.compactable:
                continue

            # Re-check branch conditions on fresh snapshot (detect mid-batch user continuation!)
            still_a = (
                idle_tokens > 0
                and fresh_analysis.tokens >= idle_tokens
                and fresh_idle >= idle_min_sec
                and (idle_max_sec <= 0 or fresh_idle <= idle_max_sec)
            )
            still_b = False
            if matched_job is not None and immediate_tokens > 0 and fresh_idle >= FALLBACK_MIN_IDLE_SEC:
                if (
                    not _has_user_continuation(
                        tx_path, matched_job.last_step_index, matched_job.file_size
                    )
                    and fresh_analysis.last_step_index == matched_job.last_step_index
                    and fresh_analysis.tokens >= immediate_tokens
                    and (now_send - matched_job.stop_ts) <= job_ttl_sec
                ):
                    still_b = True

            if not still_a and not still_b:
                continue

            # Mid-batch continuation check for Branch (a) as well
            if (
                not still_b
                and fresh_analysis.last_user_input_step_index > initial_analysis.last_step_index
            ):
                continue

            cooldown_sec = channels.float_env("AGC_COOLDOWN_SEC", agc_env.DEFAULT_COOLDOWN_SEC, env)
            blocked, block_reason = channels.is_dedup_or_cooldown_blocked(
                state,
                fresh_row.app_dir,
                fresh_row.conversation_id,
                fresh_analysis.last_step_index,
                now=now_send,
                cooldown_sec=cooldown_sec,
            )
            if blocked:
                logger.info(
                    "Scan skipped %s:%s (%s)",
                    fresh_row.app_dir,
                    fresh_row.conversation_id,
                    block_reason,
                )
                continue

            cwd = uri.first_workspace_path(fresh_row.workspace_uris)
            if not cwd or not os.path.isdir(cwd):
                key = state_mod.make_compacted_key(fresh_row.app_dir, fresh_row.conversation_id)
                if not dry_run:
                    state["compacted"][key] = {
                        "lastStepIndex": fresh_analysis.last_step_index,
                        "attemptedAt": now_send,
                        "tokensBefore": fresh_analysis.tokens,
                        "channel": fresh_row.channel,
                        "status": "skip_cwd",
                        "detail": "invalid_or_missing_workspace_cwd",
                    }
                    try:
                        state_mod.save_state(state, env)
                    except OSError:
                        pass
                logger.info("Scan skipped %s (skip_cwd)", key)
                continue

            if dry_run:
                logger.info(
                    "Dry-run candidate %s:%s branch=%s tokens=%d idle=%.1fs",
                    fresh_row.app_dir,
                    fresh_row.conversation_id,
                    "fallback" if still_b else "idle",
                    fresh_analysis.tokens,
                    fresh_idle,
                )
                continue

            # Consume Stop job atomically before sending on Branch (b)
            if still_b and matched_job is not None:
                if not _claim_job(matched_job):
                    continue

            channels.execute_compaction_transaction(
                state=state,
                channels_data=channels_data,
                app_dir=fresh_row.app_dir,
                store_channel=fresh_row.channel,
                cid=fresh_row.conversation_id,
                cwd=cwd,
                transcript_path=tx_path,
                baseline_step_index=fresh_analysis.last_step_index,
                baseline_file_size=fresh_analysis.file_size,
                tokens=fresh_analysis.tokens,
                environ=env,
                now=now_send,
                version_cache=version_cache,
            )

        return 0


def main(
    argv: list[str] | None = None,
    environ: dict[str, str] | None = None,
    plugin_root: str | None = None,
) -> int:
    """Entrypoint for idle compaction scan. Fail-open: logs errors and exits 0."""
    parser = argparse.ArgumentParser(prog="agc-idle-scan", add_help=True)
    parser.add_argument("--dry-run", action="store_true", help="Evaluate candidates without sending")
    parser.add_argument("--plugin-root", default="", help="Override plugin root directory")
    try:
        args = parser.parse_args(argv)
        resolved_root = args.plugin_root or plugin_root
        return run_scan(environ=environ, plugin_root=resolved_root, dry_run=args.dry_run)
    except SystemExit:
        return 0
    except BaseException as exc:
        try:
            agc_log.get_logger("compact.scan", environ).warning(
                "Scan suppressed unhandled error: %s", exc
            )
        except BaseException:
            pass
        return 0
