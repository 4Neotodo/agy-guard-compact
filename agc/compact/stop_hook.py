"""Stop hook implementation: fast zero-SQLite filter, job snapshot, detached worker spawn."""

from __future__ import annotations

import json
import math
import ntpath
import os
import re
import time
from typing import Any

from agc.common import env as agc_env
from agc.common import failopen
from agc.common import log as agc_log
from agc.common import winpath
from agc.compact import discover, spawn, state as state_mod, store

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _default_plugin_root() -> str:
    return ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))


def _safe_cid_for_filename(cid: str) -> str:
    cleaned = _SAFE_FILENAME_RE.sub("_", cid).strip("._")
    return cleaned[:80] if cleaned else "conv"


def _handle_stop(stdin_text: str, environ: dict[str, str]) -> None:
    if agc_env.bool_env("AGC_DISABLE_COMPACT", False, environ):
        return

    threshold = agc_env.int_env(
        "AGC_IMMEDIATE_TOKENS",
        agc_env.DEFAULT_IMMEDIATE_TOKENS,
        environ,
    )
    if threshold <= 0:
        return

    if not stdin_text or not stdin_text.strip():
        return
    try:
        payload: Any = json.loads(stdin_text)
    except ValueError:
        return
    if not isinstance(payload, dict):
        return

    # Fast zero-I/O filters (§3.2, F3)
    parent_cid = payload.get("parentConversationId")
    if isinstance(parent_cid, str) and parent_cid.strip():
        return

    if payload.get("terminationReason") != "NO_TOOL_CALL":
        return

    if payload.get("fullyIdle") is not True:
        return

    if payload.get("continuationActive") is True:
        return

    last_user_input = payload.get("lastUserInput")
    if isinstance(last_user_input, str) and store.is_exact_compact_command(last_user_input):
        return

    cid = payload.get("conversationId")
    transcript_path = payload.get("transcriptPath")
    if not isinstance(cid, str) or not cid.strip():
        return
    if not isinstance(transcript_path, str) or not transcript_path.strip():
        return
    cid = cid.strip()
    transcript_path = transcript_path.strip()

    if not store.is_valid_conversation_id(cid):
        return

    store_root, app_dir, channel = discover.classify_transcript_store(transcript_path, environ)
    if channel != "acp" or not store_root or not app_dir:
        return

    expected_store_root = winpath.normalize(ntpath.join(agc_env.gemini_dir(environ), app_dir))
    if not winpath.is_same_path(store_root, expected_store_root):
        return

    canonical_tx = winpath.normalize(store.transcript_path_for(expected_store_root, cid))
    if not winpath.is_same_path(transcript_path, canonical_tx):
        return
    ok_tx, _ = store.is_transcript_within_store(expected_store_root, cid, transcript_path)
    if not ok_tx:
        return

    # Stepped tail read only (NEVER opens SQLite in Stop hook)
    analysis = store.analyze_transcript(canonical_tx)
    if not analysis.compactable:
        return
    if analysis.tokens < threshold:
        return
    if analysis.last_step_index < 0 or analysis.file_size <= 0:
        return

    prefix_sha = store.compute_file_prefix_sha256(canonical_tx, analysis.file_size)
    if not prefix_sha or not store.is_valid_sha256_hex(prefix_sha):
        return

    stop_ts = time.time()
    if not math.isfinite(stop_ts) or stop_ts <= 0.0:
        return
    ts_ms = int(stop_ts * 1000)

    plugin_root = agc_env.str_env("PLUGIN_ROOT", "", environ) or _default_plugin_root()
    jobs_dir = state_mod.jobs_dir_path(environ)
    job_name = f"{_safe_cid_for_filename(cid)}-{ts_ms}.json"
    job_path = ntpath.join(jobs_dir, job_name)

    job_payload = {
        "cid": cid,
        "storeRoot": expected_store_root,
        "appDir": app_dir,
        "transcriptPath": canonical_tx,
        "lastStepIndex": analysis.last_step_index,
        "fileSize": analysis.file_size,
        "prefixSha256": prefix_sha.lower(),
        "stopTs": stop_ts,
        "tokens": analysis.tokens,
        "pluginRoot": plugin_root,
    }
    state_mod.atomic_write_json(job_path, job_payload, environ=environ)
    spawn.spawn_worker(job_path, plugin_root=plugin_root, environ=environ)


def main(stdin_text: str, environ: dict[str, str]) -> str:
    """Stop hook entrypoint. Always returns '{}' (fail-open, never emits decision)."""
    try:
        _handle_stop(stdin_text, environ)
    except BaseException as exc:
        try:
            agc_log.get_logger("compact.stop_hook", environ).warning(
                "Stop hook suppressed error: %s", exc
            )
        except BaseException:
            pass
    return failopen.emit_stop_noop()
