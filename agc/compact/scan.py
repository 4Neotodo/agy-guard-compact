"""Scheduled idle & Stop-job fallback compaction scanner."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import ntpath
import os
import time
from typing import Any

from agc.common import env as agc_env
from agc.common import log as agc_log
from agc.common import winpath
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
    store_root: str
    transcript_path: str
    last_step_index: int
    file_size: int
    stop_ts: float
    tokens: int
    prefix_sha256: str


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

        ok_job, invalid_reason, parsed = store.validate_stop_job_snapshot(
            data,
            environ=environ,
            now=now,
            job_ttl_sec=job_ttl_sec,
        )
        if not ok_job:
            if invalid_reason == "job_ttl_expired":
                try:
                    os.unlink(full_path)
                except OSError:
                    pass
            continue

        cid = parsed["cid"]
        app_dir = parsed["app_dir"]
        step_idx = parsed["last_step_index"]
        job = PendingJob(
            path=full_path,
            cid=cid,
            app_dir=app_dir,
            store_root=parsed["store_root"],
            transcript_path=parsed["transcript_path"],
            last_step_index=step_idx,
            file_size=parsed["file_size"],
            stop_ts=parsed["stop_ts"],
            tokens=parsed["tokens"],
            prefix_sha256=parsed["prefix_sha256"],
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


def _has_user_continuation(
    transcript_path: str,
    baseline_step_index: int,
    baseline_file_size: int,
    baseline_prefix_sha256: str | None = None,
) -> bool:
    delta = store.read_steps_after(
        transcript_path,
        baseline_step_index,
        baseline_file_size,
        baseline_prefix_sha256=baseline_prefix_sha256,
    )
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

        ok_enabled, en_reason = enabled.is_plugin_enabled(plugin_root=root, environ=env)
        if not ok_enabled:
            logger.info("Scan skipped: compaction disabled (%s)", en_reason)
            return 0

        try:
            state = state_mod.load_state(env)
            now = now_fn()
            channels.recover_stale_in_flight(state, env, now=now)
        except state_mod.StateCorruptError:
            channels.handle_state_corrupt(env)
            return 0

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

        for cand in rows:
            if not store.is_valid_conversation_id(cand.conversation_id):
                continue
            if cand.last_modified_ts is None:
                continue
            now_cand = now_fn()
            idle_sec = now_cand - cand.last_modified_ts
            if idle_sec < MIN_SQLITE_IDLE_SEC:
                continue

            try:
                tx_path = store.transcript_path_for(cand.store_root, cand.conversation_id)
            except ValueError:
                continue
            ok_tx, _ = store.is_transcript_within_store(cand.store_root, cand.conversation_id, tx_path)
            if not ok_tx:
                continue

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

            # Branch (b): Stop-job fallback (ONLY when immediate_tokens > 0 and valid canonical matching job exists)
            matched_job: PendingJob | None = None
            branch_b = False
            if immediate_tokens > 0 and idle_sec >= FALLBACK_MIN_IDLE_SEC:
                job_key = (cand.app_dir, cand.conversation_id, initial_analysis.last_step_index)
                job_cand = valid_jobs.get(job_key)
                if (
                    job_cand is not None
                    and winpath.is_same_path(job_cand.store_root, cand.store_root)
                    and winpath.is_same_path(job_cand.transcript_path, tx_path)
                    and math.isfinite(job_cand.stop_ts)
                    and job_cand.stop_ts <= now_cand
                    and (now_cand - job_cand.stop_ts) <= job_ttl_sec
                    and initial_analysis.file_size == job_cand.file_size
                    and initial_analysis.tokens >= immediate_tokens
                ):
                    ok_jm_init, _ = store.verify_job_matches_transcript(
                        tx_path,
                        last_step_index=job_cand.last_step_index,
                        file_size=job_cand.file_size,
                        prefix_sha256=job_cand.prefix_sha256,
                    )
                    if ok_jm_init:
                        matched_job = job_cand
                        branch_b = True

            if not branch_a and not branch_b:
                continue

            # Per-candidate fresh re-verification inside lock right before sending (§3.2, §3.3)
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
                ok_jm_fresh, _ = store.verify_job_matches_transcript(
                    tx_path,
                    last_step_index=matched_job.last_step_index,
                    file_size=matched_job.file_size,
                    prefix_sha256=matched_job.prefix_sha256,
                )
                if (
                    ok_jm_fresh
                    and not _has_user_continuation(
                        tx_path,
                        matched_job.last_step_index,
                        matched_job.file_size,
                        matched_job.prefix_sha256,
                    )
                    and fresh_analysis.last_step_index == matched_job.last_step_index
                    and fresh_analysis.file_size == matched_job.file_size
                    and fresh_analysis.tokens >= immediate_tokens
                    and matched_job.stop_ts <= now_send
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

            if still_b and matched_job is not None:
                tx_base_step = matched_job.last_step_index
                tx_base_size = matched_job.file_size
                baseline_prefix_sha = matched_job.prefix_sha256
                cand_stop_ts: float | None = matched_job.stop_ts
                gate_job: dict[str, Any] = {
                    "cid": fresh_row.conversation_id,
                    "storeRoot": matched_job.store_root,
                    "appDir": fresh_row.app_dir,
                    "transcriptPath": matched_job.transcript_path,
                    "lastStepIndex": tx_base_step,
                    "fileSize": tx_base_size,
                    "prefixSha256": baseline_prefix_sha,
                    "stopTs": matched_job.stop_ts,
                    "tokens": fresh_analysis.tokens,
                    "pluginRoot": root,
                    "storeChannel": fresh_row.channel,
                    "channel": fresh_row.channel,
                }
                gate_ctx: dict[str, Any] = {
                    "environ": env,
                    "state": state,
                    "reload_channels": True,
                    "plugin_root": root,
                    "db_path": fresh_row.db_path,
                    "mode": "stop_job",
                    "check_enabled": True,
                    "check_sqlite": True,
                    "require_ttl": True,
                    "min_idle_sec": FALLBACK_MIN_IDLE_SEC,
                    "expected_target": {
                        "cid": fresh_row.conversation_id,
                        "appDir": fresh_row.app_dir,
                        "channel": fresh_row.channel,
                        "transcriptPath": matched_job.transcript_path,
                        "lastStepIndex": tx_base_step,
                        "fileSize": tx_base_size,
                        "prefixSha256": baseline_prefix_sha,
                        "stopTs": matched_job.stop_ts,
                    },
                }
            else:
                tx_base_step = fresh_analysis.last_step_index
                tx_base_size = fresh_analysis.file_size
                baseline_prefix_sha = store.compute_file_prefix_sha256(tx_path, fresh_analysis.file_size)
                if not baseline_prefix_sha:
                    continue
                cand_stop_ts = None
                gate_job = {
                    "cid": fresh_row.conversation_id,
                    "storeRoot": fresh_row.store_root,
                    "appDir": fresh_row.app_dir,
                    "transcriptPath": tx_path,
                    "lastStepIndex": tx_base_step,
                    "fileSize": tx_base_size,
                    "prefixSha256": baseline_prefix_sha,
                    "tokens": fresh_analysis.tokens,
                    "pluginRoot": root,
                    "storeChannel": fresh_row.channel,
                    "channel": fresh_row.channel,
                }
                gate_ctx = {
                    "environ": env,
                    "state": state,
                    "reload_channels": True,
                    "plugin_root": root,
                    "db_path": fresh_row.db_path,
                    "mode": "idle_scan",
                    "check_enabled": True,
                    "check_sqlite": True,
                    "require_ttl": False,
                    "expected_target": {
                        "cid": fresh_row.conversation_id,
                        "appDir": fresh_row.app_dir,
                        "channel": fresh_row.channel,
                        "transcriptPath": tx_path,
                        "lastStepIndex": tx_base_step,
                        "fileSize": tx_base_size,
                        "prefixSha256": baseline_prefix_sha,
                        "stopTs": None,
                    },
                }

            # Single authoritative 3-stage gate per candidate with live version/SQLite/transcript checks
            gate = channels.final_send_gate(gate_job, gate_ctx, now_fn=now_fn)
            if not gate.ok:
                if gate.reason.startswith("disabled:"):
                    logger.info("Scan stopped mid-batch: disabled (%s)", gate.reason)
                    return 0
                if gate.status == "disabled":
                    logger.info("Scan stopped mid-batch: ACP channel disabled (%s)", gate.reason)
                    return 0
                key = state_mod.make_compacted_key(fresh_row.app_dir, fresh_row.conversation_id)
                if gate.status == "pending_manual":
                    if not dry_run:
                        state_mod.set_compacted_record(
                            state,
                            key,
                            {
                                "cid": fresh_row.conversation_id,
                                "appDir": fresh_row.app_dir,
                                "channel": "acp",
                                "status": "pending_manual",
                                "lastStepIndex": tx_base_step,
                                "attemptedAt": gate.now if gate.now > 0.0 else now_send,
                                "tokensBefore": gate.tokens or fresh_analysis.tokens,
                                "detail": gate.reason,
                            },
                        )
                        try:
                            state_mod.save_state(state, env)
                        except OSError:
                            logger.warning("Failed to record pending_manual for %s", key)
                    logger.info("Scan candidate %s pending_manual (%s)", key, gate.reason)
                    continue
                if gate.status == "skip_cwd":
                    if not dry_run:
                        state_mod.set_compacted_record(
                            state,
                            key,
                            {
                                "cid": fresh_row.conversation_id,
                                "appDir": fresh_row.app_dir,
                                "channel": fresh_row.channel or "acp",
                                "status": "skip_cwd",
                                "lastStepIndex": tx_base_step,
                                "attemptedAt": gate.now if gate.now > 0.0 else now_send,
                                "tokensBefore": gate.tokens or fresh_analysis.tokens,
                                "detail": gate.reason,
                            },
                        )
                        try:
                            state_mod.save_state(state, env)
                        except OSError:
                            pass
                    logger.info("Scan skipped %s (skip_cwd)", key)
                    continue
                logger.info(
                    "Scan skipped %s:%s (%s)",
                    fresh_row.app_dir,
                    fresh_row.conversation_id,
                    gate.reason,
                )
                continue

            if dry_run:
                logger.info(
                    "Dry-run candidate %s:%s branch=%s tokens=%d idle=%.1fs",
                    fresh_row.app_dir,
                    fresh_row.conversation_id,
                    "fallback" if still_b else "idle",
                    gate.tokens,
                    fresh_idle,
                )
                continue

            # Consume Stop job atomically before sending on Branch (b)
            if still_b and matched_job is not None:
                if not _claim_job(matched_job):
                    continue

            bound_target = channels.CompactionTarget(
                cid=gate.cid,
                app_dir=gate.app_dir,
                channel=fresh_row.channel or "acp",
                store_root=gate.store_root,
                transcript_path=gate.transcript_path,
                cwd=gate.cwd,
                baseline_step_index=gate.baseline_step_index,
                baseline_file_size=gate.baseline_file_size,
                baseline_prefix_sha256=gate.baseline_prefix_sha256,
                tokens=gate.tokens,
                plugin_root=root,
                stop_ts=cand_stop_ts,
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
