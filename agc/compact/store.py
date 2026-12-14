"""Read-only SQLite store querying, stepped transcript tail reading, and archive detection."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import ntpath
import os
from pathlib import Path
import re
import sqlite3
from typing import Any

from agc.common import env as agc_env
from agc.common import log as agc_log
from agc.common import winpath
from agc.compact import discover
from agc.compact.discover import StoreInfo

IDLE_STATUS = "CASCADE_RUN_STATUS_IDLE"
TAIL_WINDOW_SIZES: tuple[int, ...] = (256 * 1024, 1024 * 1024, 4 * 1024 * 1024)
MAX_STRICT_DELTA_BYTES = 16 * 1024 * 1024
_HASH_CHUNK_BYTES = 64 * 1024
MEANINGFUL_STEP_TYPES = frozenset({"USER_INPUT", "PLANNER_RESPONSE", "CHECKPOINT"})

_FRAC_TRUNC_RE = re.compile(r"(\.\d{6})\d+")
_USER_REQUEST_RE = re.compile(
    r"^\s*<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>\s*$",
    re.DOTALL,
)
_ARCHIVED_RE = re.compile(r"(?m)^\s*archived\s*:\s*true\b")

_QUERY_BASE = """
SELECT conversation_id, title, step_count, last_modified_time, workspace_uris,
       status, parent_conversation_id, nesting_depth, not_fully_idle, killed,
       last_user_input_step_index, app_data_dir
FROM conversation_summaries
WHERE COALESCE(parent_conversation_id, '') = ''
  AND COALESCE(nesting_depth, 0) = 0
  AND COALESCE(killed, 0) = 0
  AND COALESCE(not_fully_idle, 0) = 0
  AND app_data_dir = :dir_name
  AND status = :idle_status
"""


@dataclass(frozen=True)
class ConversationRow:
    """A top-level idle conversation row attributed to its owning store."""

    conversation_id: str
    app_dir: str
    store_root: str
    db_path: str
    channel: str
    title: str
    step_count: int
    last_modified_time: str
    last_modified_ts: float | None
    workspace_uris: str
    status: str
    last_user_input_step_index: int


@dataclass(frozen=True)
class TranscriptAnalysis:
    """Result of stepped tail-reading and compactability evaluation of transcript.jsonl."""

    compactable: bool
    reason: str
    tokens: int = 0
    last_step_index: int = -1
    last_planner_step_index: int = -1
    last_user_input_step_index: int = -1
    last_user_input_text: str = ""
    file_size: int = 0
    window_bytes: int = 0


@dataclass(frozen=True)
class DeltaReadResult:
    """Result of reading transcript steps strictly after a baseline step_index."""

    ok: bool
    reason: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    file_size: int = 0
    truncated: bool = False
    partial: bool = False


@dataclass(frozen=True)
class BaselineSnapshot:
    """Transcript baseline with byte offset and prefix SHA-256 continuity digest."""

    last_step_index: int
    file_size: int
    prefix_sha256: str


_INVALID_CID_CHARS = frozenset(("/", "\\", ":", "\x00", "*", "?", '"', "<", ">", "|"))


def is_valid_conversation_id(cid: Any) -> bool:
    """Return True iff cid is a safe non-empty single path segment identifier."""
    if not isinstance(cid, str):
        return False
    s = cid.strip()
    if not s or s != cid:
        return False
    if any((ch in _INVALID_CID_CHARS or ord(ch) < 32) for ch in s):
        return False
    if s in (".", "..") or ".." in s or s.endswith("."):
        return False
    if ntpath.isabs(s) or winpath.is_drive_relative(s) or ntpath.basename(s) != s:
        return False
    return True


def transcript_path_for(store_root: str, cid: str) -> str:
    """Return standard transcript.jsonl path for a validated single-segment cid in store_root."""
    if not isinstance(store_root, str) or not store_root.strip():
        raise ValueError("store_root must be a non-empty string")
    if not is_valid_conversation_id(cid):
        raise ValueError(f"Invalid conversation_id: {cid!r}")
    norm_root = winpath.normalize(ntpath.abspath(store_root.strip()))
    brain_root = winpath.normalize(ntpath.join(norm_root, "brain"))
    conv_dir = winpath.normalize(ntpath.join(brain_root, cid))
    if not winpath.is_within(conv_dir, brain_root) or winpath.is_same_path(conv_dir, brain_root):
        raise ValueError(f"Conversation directory escapes store brain root: {cid!r}")
    return winpath.normalize(ntpath.join(conv_dir, ".system_generated", "logs", "transcript.jsonl"))


def annotation_path_for(store_root: str, cid: str) -> str:
    """Return annotations/<cid>.pbtxt path for a validated single-segment cid in store_root."""
    if not isinstance(store_root, str) or not store_root.strip():
        raise ValueError("store_root must be a non-empty string")
    if not is_valid_conversation_id(cid):
        raise ValueError(f"Invalid conversation_id: {cid!r}")
    norm_root = winpath.normalize(ntpath.abspath(store_root.strip()))
    ann_root = winpath.normalize(ntpath.join(norm_root, "annotations"))
    ann_path = winpath.normalize(ntpath.join(ann_root, f"{cid}.pbtxt"))
    if not winpath.is_within(ann_path, ann_root) or winpath.is_same_path(ann_path, ann_root):
        raise ValueError(f"Annotation path escapes annotations root: {cid!r}")
    return ann_path


def is_transcript_within_store(
    store_root: str,
    cid: str,
    transcript_path: str,
) -> tuple[bool, str]:
    """Verify cid is a valid single segment and canonical/real transcriptPath live strictly under <storeRoot>\\brain\\<cid>\\."""
    if not is_valid_conversation_id(cid):
        return False, "invalid_cid"
    if not isinstance(store_root, str) or not store_root.strip():
        return False, "invalid_store_root"
    if not isinstance(transcript_path, str) or not transcript_path.strip():
        return False, "missing_transcript_path"

    try:
        expected_tx = transcript_path_for(store_root, cid)
    except ValueError:
        return False, "invalid_transcript_path"

    norm_root = winpath.normalize(ntpath.abspath(store_root.strip()))
    expected_conv = winpath.normalize(ntpath.join(norm_root, "brain", cid))
    norm_tx = winpath.normalize(ntpath.abspath(transcript_path.strip()))
    if not winpath.is_same_path(norm_tx, expected_tx):
        return False, "transcript_path_mismatch"
    if not winpath.is_within(norm_tx, expected_conv) or winpath.is_same_path(norm_tx, expected_conv):
        return False, "transcript_outside_conv_dir"

    try:
        real_store_root = winpath.normalize(os.path.realpath(norm_root))
        real_conv_root = winpath.normalize(ntpath.join(real_store_root, "brain", cid))
        real_expected_tx = winpath.normalize(
            ntpath.join(real_conv_root, ".system_generated", "logs", "transcript.jsonl")
        )
        real_tx = winpath.normalize(os.path.realpath(norm_tx))
    except OSError:
        return False, "transcript_realpath_error"

    if not winpath.is_within(real_tx, real_conv_root) or winpath.is_same_path(real_tx, real_conv_root):
        return False, "transcript_realpath_escape"
    if not winpath.is_same_path(real_tx, real_expected_tx):
        return False, "transcript_realpath_mismatch"
    return True, "ok"


def strip_user_request_tags(text: str | None) -> str:
    """Remove optional <USER_REQUEST>...</USER_REQUEST> wrapper and trim whitespace."""
    if not isinstance(text, str):
        return ""
    m = _USER_REQUEST_RE.match(text)
    inner = m.group(1) if m else text
    return inner.strip()


def is_exact_compact_command(text: str | None) -> bool:
    """Return True iff text (after unwrapping <USER_REQUEST>) is exact '/compact'."""
    return strip_user_request_tags(text) == "/compact"


def parse_timestamp(raw: str | int | float | None) -> float | None:
    """Parse Antigravity ISO-8601 timestamps (including >6 fractional digits) to UTC epoch seconds."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    s = _FRAC_TRUNC_RE.sub(r"\1", s)
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _valid_step_index(step: dict[str, Any]) -> int | None:
    idx = step.get("step_index")
    if isinstance(idx, int) and not isinstance(idx, bool) and idx >= 0:
        return idx
    return None


def _nonneg_int(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return 0


def _open_readonly_sqlite(db_path: str, timeout: float = 2.0) -> sqlite3.Connection:
    uri = Path(ntpath.abspath(db_path)).as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=timeout)


def _row_to_model(
    row: tuple[Any, ...],
    *,
    app_dir: str,
    store_root: str,
    db_path: str,
    channel: str,
) -> ConversationRow | None:
    cid = row[0]
    row_app_dir = row[11]
    row_status = row[5]
    if not is_valid_conversation_id(cid):
        return None
    if not isinstance(row_app_dir, str) or row_app_dir != app_dir:
        return None
    if row_status != IDLE_STATUS:
        return None
    step_count = int(row[2]) if isinstance(row[2], int) and not isinstance(row[2], bool) else 0
    last_mod_raw = str(row[3]) if row[3] is not None else ""
    last_user_idx = (
        int(row[10]) if isinstance(row[10], int) and not isinstance(row[10], bool) else -1
    )
    return ConversationRow(
        conversation_id=cid,
        app_dir=app_dir,
        store_root=store_root,
        db_path=db_path,
        channel=channel,
        title=str(row[1] or ""),
        step_count=step_count,
        last_modified_time=last_mod_raw,
        last_modified_ts=parse_timestamp(row[3]),
        workspace_uris=str(row[4] or ""),
        status=str(row_status),
        last_user_input_step_index=last_user_idx,
    )


def query_store_candidates(
    store: StoreInfo,
    *,
    timeout: float = 2.0,
    environ: dict[str, str] | None = None,
    log_enabled: bool = True,
) -> list[ConversationRow]:
    """Query top-level idle conversations strictly attributed to store.app_dir."""
    if not os.path.isfile(store.db_path):
        return []
    try:
        with contextlib.closing(_open_readonly_sqlite(store.db_path, timeout=timeout)) as conn:
            cur = conn.execute(
                _QUERY_BASE,
                {"dir_name": store.app_dir, "idle_status": IDLE_STATUS},
            )
            raw_rows = cur.fetchall()
    except (sqlite3.Error, OSError) as exc:
        if log_enabled:
            agc_log.get_logger("compact.store", environ).warning(
                "SQLite read failed for %s: %s", store.db_path, exc
            )
        return []

    results: list[ConversationRow] = []
    for raw in raw_rows:
        model = _row_to_model(
            raw,
            app_dir=store.app_dir,
            store_root=store.store_root,
            db_path=store.db_path,
            channel=store.channel,
        )
        if model is not None:
            results.append(model)
    return results


def query_all_stores(
    stores: list[StoreInfo],
    *,
    timeout: float = 2.0,
    environ: dict[str, str] | None = None,
) -> list[ConversationRow]:
    """Query all discovered stores and deduplicate cross-store conversations by cid."""
    by_cid: dict[str, ConversationRow] = {}
    for st in stores:
        for row in query_store_candidates(st, timeout=timeout, environ=environ):
            existing = by_cid.get(row.conversation_id)
            if existing is None:
                by_cid[row.conversation_id] = row
            else:
                # Prefer the newer row if duplicated despite strict app_data_dir attribution
                cur_ts = row.last_modified_ts or 0.0
                old_ts = existing.last_modified_ts or 0.0
                if cur_ts > old_ts:
                    by_cid[row.conversation_id] = row
    return list(by_cid.values())


def get_conversation_row(
    db_path: str,
    app_dir: str,
    store_root: str,
    cid: str,
    *,
    channel: str = "acp",
    timeout: float = 2.0,
    environ: dict[str, str] | None = None,
) -> ConversationRow | None:
    """Re-read a single conversation row by cid with strict attribution and IDLE checks."""
    if not is_valid_conversation_id(cid) or not isinstance(app_dir, str) or not app_dir or not os.path.isfile(db_path):
        return None
    sql = _QUERY_BASE + "  AND conversation_id = :cid\nLIMIT 1\n"
    try:
        with contextlib.closing(_open_readonly_sqlite(db_path, timeout=timeout)) as conn:
            cur = conn.execute(
                sql,
                {"dir_name": app_dir, "idle_status": IDLE_STATUS, "cid": cid},
            )
            raw = cur.fetchone()
    except (sqlite3.Error, OSError) as exc:
        agc_log.get_logger("compact.store", environ).warning(
            "SQLite lookup failed for %s (%s): %s", db_path, cid, exc
        )
        return None
    if raw is None:
        return None
    return _row_to_model(
        raw,
        app_dir=app_dir,
        store_root=store_root,
        db_path=db_path,
        channel=channel,
    )


def _check_tail_line_complete(
    raw_lines: list[bytes],
    *,
    at_start: bool,
    has_larger_window: bool,
) -> tuple[str, str]:
    """Verify the final non-empty line in the current tail window.

    Returns (status, reason) where status is "ok", "expand", or "fail".
    """
    last_idx: int | None = None
    for idx in range(len(raw_lines) - 1, -1, -1):
        if raw_lines[idx].strip():
            last_idx = idx
            break
    if last_idx is None:
        if not at_start and has_larger_window:
            return "expand", "blank_tail_window"
        return "fail", "transcript_empty"

    if not at_start and last_idx == 0:
        if has_larger_window:
            return "expand", "incomplete_last_line_window"
        if not raw_lines[0].endswith(b"\n"):
            return "fail", "partial_tail_writing"
        return "fail", "tail_line_exceeds_window"

    last_line = raw_lines[last_idx]
    ends_with_nl = last_line.endswith(b"\n")
    stripped = last_line.rstrip(b"\r\n")
    try:
        decoded = stripped.decode("utf-8")
        obj = json.loads(decoded)
    except (UnicodeDecodeError, ValueError):
        if not ends_with_nl:
            return "fail", "partial_tail_writing"
        return "fail", "corrupt_tail_line"

    if not isinstance(obj, dict):
        if not ends_with_nl:
            return "fail", "partial_tail_writing"
        return "fail", "corrupt_tail_line"
    return "ok", "ok"


def _parse_json_lines(lines: list[bytes]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            steps.append(obj)
    return steps


def analyze_transcript(transcript_path: str) -> TranscriptAnalysis:
    """Stepped tail-read (256 KiB -> 1 MiB -> 4 MiB) and evaluate compactability."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return TranscriptAnalysis(compactable=False, reason="transcript_missing")

    try:
        with open(transcript_path, "rb") as f:
            file_size = os.fstat(f.fileno()).st_size
            if file_size <= 0:
                return TranscriptAnalysis(
                    compactable=False, reason="transcript_empty", file_size=0
                )

            parsed_steps: list[dict[str, Any]] = []
            used_window = 0

            for idx_w, chunk_size in enumerate(TAIL_WINDOW_SIZES):
                read_len = min(file_size, chunk_size)
                at_start = read_len == file_size
                has_larger = idx_w < len(TAIL_WINDOW_SIZES) - 1
                f.seek(file_size - read_len)
                raw = f.read(read_len)
                used_window = read_len

                raw_lines = raw.splitlines(keepends=True)
                tail_status, tail_reason = _check_tail_line_complete(
                    raw_lines, at_start=at_start, has_larger_window=has_larger
                )
                if tail_status == "expand":
                    continue
                if tail_status != "ok":
                    return TranscriptAnalysis(
                        compactable=False,
                        reason=tail_reason,
                        file_size=file_size,
                        window_bytes=used_window,
                    )

                window_lines = raw_lines if at_start else raw_lines[1:]
                parsed_steps = _parse_json_lines(window_lines)

                has_planner = False
                has_user = False
                for st in parsed_steps:
                    if _valid_step_index(st) is None:
                        continue
                    stype = st.get("type")
                    if stype == "PLANNER_RESPONSE":
                        has_planner = True
                    elif stype == "USER_INPUT":
                        has_user = True

                if (has_planner and has_user) or at_start:
                    break
    except OSError:
        return TranscriptAnalysis(compactable=False, reason="transcript_unreadable")

    max_step_index = -1
    last_meaningful: dict[str, Any] | None = None
    last_meaningful_idx = -1
    last_user_step: dict[str, Any] | None = None
    last_user_idx = -1

    for st in parsed_steps:
        idx = _valid_step_index(st)
        if idx is None:
            continue
        if idx > max_step_index:
            max_step_index = idx
        stype = st.get("type")
        if stype in MEANINGFUL_STEP_TYPES:
            last_meaningful = st
            last_meaningful_idx = idx
        if stype == "USER_INPUT":
            last_user_step = st
            last_user_idx = idx

    if max_step_index < 0 or last_meaningful is None:
        return TranscriptAnalysis(
            compactable=False,
            reason="no_valid_steps",
            file_size=file_size,
            window_bytes=used_window,
        )

    last_type = last_meaningful.get("type")
    if last_type != "PLANNER_RESPONSE":
        return TranscriptAnalysis(
            compactable=False,
            reason=f"last_step_{str(last_type).lower()}",
            last_step_index=max_step_index,
            last_user_input_step_index=last_user_idx,
            file_size=file_size,
            window_bytes=used_window,
        )

    if last_meaningful.get("status") != "DONE":
        return TranscriptAnalysis(
            compactable=False,
            reason="planner_not_done",
            last_step_index=max_step_index,
            last_planner_step_index=last_meaningful_idx,
            last_user_input_step_index=last_user_idx,
            file_size=file_size,
            window_bytes=used_window,
        )

    if last_user_step is None:
        return TranscriptAnalysis(
            compactable=False,
            reason="missing_user_input",
            last_step_index=max_step_index,
            last_planner_step_index=last_meaningful_idx,
            file_size=file_size,
            window_bytes=used_window,
        )

    unwrapped_user = strip_user_request_tags(last_user_step.get("content"))
    if unwrapped_user == "/compact":
        return TranscriptAnalysis(
            compactable=False,
            reason="last_user_input_compact",
            last_step_index=max_step_index,
            last_planner_step_index=last_meaningful_idx,
            last_user_input_step_index=last_user_idx,
            last_user_input_text=unwrapped_user,
            file_size=file_size,
            window_bytes=used_window,
        )

    tokens = _nonneg_int(last_meaningful.get("input_tokens")) + _nonneg_int(
        last_meaningful.get("cache_read_tokens")
    )
    return TranscriptAnalysis(
        compactable=True,
        reason="ok",
        tokens=tokens,
        last_step_index=max_step_index,
        last_planner_step_index=last_meaningful_idx,
        last_user_input_step_index=last_user_idx,
        last_user_input_text=unwrapped_user,
        file_size=file_size,
        window_bytes=used_window,
    )


def _hash_stream_prefix(f: Any, byte_offset: int) -> str | None:
    """Compute SHA-256 hex digest of exactly [0, byte_offset) from open binary file f."""
    if byte_offset < 0:
        return None
    f.seek(0)
    h = hashlib.sha256()
    remaining = byte_offset
    while remaining > 0:
        chunk = f.read(min(_HASH_CHUNK_BYTES, remaining))
        if not chunk:
            return None
        h.update(chunk)
        remaining -= len(chunk)
    return h.hexdigest()


def compute_file_prefix_sha256(transcript_path: str, byte_offset: int) -> str | None:
    """Compute SHA-256 hex digest of the first byte_offset bytes of transcript_path."""
    if not transcript_path or byte_offset < 0 or not os.path.isfile(transcript_path):
        return None
    try:
        with open(transcript_path, "rb") as f:
            file_size = os.fstat(f.fileno()).st_size
            if file_size < byte_offset:
                return None
            return _hash_stream_prefix(f, byte_offset)
    except OSError:
        return None


def is_valid_sha256_hex(val: Any) -> bool:
    """Return True iff val is a strict 64-character hexadecimal SHA-256 digest."""
    if not isinstance(val, str) or len(val) != 64:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in val)


def validate_stop_job_snapshot(
    job: Any,
    *,
    environ: dict[str, str] | None,
    now: float,
    job_ttl_sec: float,
) -> tuple[bool, str, dict[str, Any]]:
    """Strictly validate Stop job fields, canonical store/transcript binding, finite stopTs, and TTL."""
    if not isinstance(job, dict):
        return False, "job_not_dict", {}

    cid_raw = job.get("cid")
    store_root_raw = job.get("storeRoot")
    app_dir_raw = job.get("appDir")
    tx_raw = job.get("transcriptPath")
    step_idx = job.get("lastStepIndex")
    file_size = job.get("fileSize")
    stop_ts = job.get("stopTs")
    prefix_raw = job.get("prefixSha256")
    tokens_raw = job.get("tokens", 0)

    if not is_valid_conversation_id(cid_raw):
        return False, "invalid_cid", {}
    cid = cid_raw

    if not isinstance(app_dir_raw, str) or app_dir_raw.strip() != app_dir_raw or app_dir_raw not in discover.STANDARD_APP_DIRS:
        return False, "invalid_app_dir", {}
    app_dir = app_dir_raw

    if not isinstance(store_root_raw, str) or not store_root_raw.strip():
        return False, "missing_store_root", {}
    if not isinstance(tx_raw, str) or not tx_raw.strip():
        return False, "missing_transcript_path", {}

    gdir = winpath.normalize(agc_env.gemini_dir(environ))
    expected_store_root = winpath.normalize(ntpath.join(gdir, app_dir))
    if not winpath.is_same_path(store_root_raw.strip(), expected_store_root):
        return False, "store_root_mismatch", {}

    expected_tx_path = winpath.normalize(transcript_path_for(expected_store_root, cid))
    if not winpath.is_same_path(tx_raw.strip(), expected_tx_path):
        return False, "transcript_path_mismatch", {}

    ok_tx, tx_reason = is_transcript_within_store(expected_store_root, cid, expected_tx_path)
    if not ok_tx:
        return False, tx_reason, {}

    c_root, c_app, c_ch = discover.classify_transcript_store(expected_tx_path, environ)
    if c_ch != "acp" or c_app != app_dir or not c_root or not winpath.is_same_path(c_root, expected_store_root):
        return False, "store_classification_mismatch", {}

    if not isinstance(step_idx, int) or isinstance(step_idx, bool) or step_idx < 0:
        return False, "invalid_last_step_index", {}
    if not isinstance(file_size, int) or isinstance(file_size, bool) or file_size <= 0:
        return False, "invalid_file_size", {}
    if not is_valid_sha256_hex(prefix_raw):
        return False, "invalid_prefix_sha256", {}
    if not isinstance(tokens_raw, int) or isinstance(tokens_raw, bool) or tokens_raw < 0:
        return False, "invalid_tokens", {}

    if not isinstance(stop_ts, (int, float)) or isinstance(stop_ts, bool):
        return False, "invalid_stop_ts", {}
    stop_ts_f = float(stop_ts)
    if not math.isfinite(stop_ts_f) or stop_ts_f <= 0.0:
        return False, "invalid_stop_ts", {}
    if not isinstance(now, (int, float)) or isinstance(now, bool) or not math.isfinite(float(now)):
        return False, "invalid_now", {}
    now_f = float(now)
    if stop_ts_f > now_f:
        return False, "future_stop_ts", {}

    age = now_f - stop_ts_f
    if not math.isfinite(job_ttl_sec) or job_ttl_sec <= 0.0 or age > job_ttl_sec:
        return False, "job_ttl_expired", {}

    return (
        True,
        "ok",
        {
            "cid": cid,
            "store_root": expected_store_root,
            "app_dir": app_dir,
            "transcript_path": expected_tx_path,
            "last_step_index": step_idx,
            "file_size": file_size,
            "stop_ts": stop_ts_f,
            "prefix_sha256": prefix_raw.lower(),
            "tokens": tokens_raw,
        },
    )


def verify_job_matches_transcript(
    transcript_path: str,
    *,
    last_step_index: int,
    file_size: int,
    prefix_sha256: str,
) -> tuple[bool, str]:
    """Verify transcript still matches exact Stop job (lastStepIndex, fileSize, prefixSha256) with no continuation."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return False, "transcript_missing"
    base = read_transcript_baseline(transcript_path)
    if base is None:
        return False, "baseline_unreadable"
    actual_step, actual_size = base
    if actual_size != file_size:
        return False, "file_size_mismatch"
    if actual_step != last_step_index:
        return False, "last_step_index_mismatch"
    actual_sha = compute_file_prefix_sha256(transcript_path, file_size)
    if not actual_sha or actual_sha != prefix_sha256.lower():
        return False, "prefix_sha256_mismatch"
    delta = read_steps_after(
        transcript_path,
        last_step_index,
        file_size,
        baseline_prefix_sha256=prefix_sha256.lower(),
    )
    if not delta.ok or delta.steps or delta.file_size != file_size:
        return False, "transcript_changed"
    return True, "ok"


def _parse_strict_delta_lines(
    raw_lines: list[bytes],
    *,
    baseline_step_index: int,
    file_size: int,
) -> DeltaReadResult:
    """Strictly parse every post-baseline JSONL line; enforce strictly increasing step_index."""
    delta: list[dict[str, Any]] = []
    prev_step_idx = baseline_step_index
    total = len(raw_lines)
    for idx_line, raw_line in enumerate(raw_lines):
        if not raw_line.strip():
            continue
        is_last = idx_line == total - 1
        ends_with_nl = raw_line.endswith(b"\n")
        try:
            decoded = raw_line.rstrip(b"\r\n").decode("utf-8")
            obj = json.loads(decoded)
        except (UnicodeDecodeError, ValueError):
            if is_last and not ends_with_nl:
                return DeltaReadResult(
                    ok=False,
                    reason="partial_tail_writing",
                    file_size=file_size,
                    partial=True,
                )
            return DeltaReadResult(
                ok=False,
                reason="corrupt_delta_line",
                file_size=file_size,
                partial=False,
            )

        if not isinstance(obj, dict):
            if is_last and not ends_with_nl:
                return DeltaReadResult(
                    ok=False,
                    reason="partial_tail_writing",
                    file_size=file_size,
                    partial=True,
                )
            return DeltaReadResult(
                ok=False,
                reason="corrupt_delta_line",
                file_size=file_size,
                partial=False,
            )

        step_idx = _valid_step_index(obj)
        if step_idx is None:
            return DeltaReadResult(
                ok=False,
                reason="unindexed_delta_step",
                file_size=file_size,
                partial=False,
            )
        if step_idx <= prev_step_idx:
            return DeltaReadResult(
                ok=False,
                reason="non_monotonic_delta_step",
                file_size=file_size,
                partial=False,
            )
        prev_step_idx = step_idx
        delta.append(obj)

    return DeltaReadResult(ok=True, reason="ok", steps=delta, file_size=file_size)


def read_steps_after(
    transcript_path: str,
    baseline_step_index: int,
    baseline_file_size: int = 0,
    baseline_prefix_sha256: str | None = None,
) -> DeltaReadResult:
    """Read all transcript steps strictly after a baseline, verifying file continuity and every delta line."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return DeltaReadResult(ok=False, reason="transcript_missing", truncated=True)

    use_strict_offset = baseline_file_size > 0 or baseline_prefix_sha256 is not None
    try:
        with open(transcript_path, "rb") as f:
            file_size = os.fstat(f.fileno()).st_size
            if baseline_file_size > 0 and file_size < baseline_file_size:
                return DeltaReadResult(
                    ok=False,
                    reason="transcript_truncated",
                    file_size=file_size,
                    truncated=True,
                )

            if use_strict_offset:
                offset = max(0, int(baseline_file_size))
                if baseline_prefix_sha256 is not None:
                    expected_hash = str(baseline_prefix_sha256).strip().lower()
                    actual_hash = _hash_stream_prefix(f, offset)
                    if not expected_hash or actual_hash is None or actual_hash != expected_hash:
                        return DeltaReadResult(
                            ok=False,
                            reason="transcript_prefix_mismatch",
                            file_size=file_size,
                            truncated=True,
                        )

                if file_size == offset:
                    return DeltaReadResult(ok=True, reason="ok", steps=[], file_size=file_size)

                delta_len = file_size - offset
                if delta_len > MAX_STRICT_DELTA_BYTES:
                    return DeltaReadResult(
                        ok=False,
                        reason="delta_exceeds_limit",
                        file_size=file_size,
                        truncated=True,
                    )

                f.seek(offset)
                delta_raw = f.read(delta_len)
                if len(delta_raw) != delta_len:
                    return DeltaReadResult(
                        ok=False,
                        reason="transcript_unreadable",
                        file_size=file_size,
                    )
                raw_lines = delta_raw.splitlines(keepends=True)
                return _parse_strict_delta_lines(
                    raw_lines,
                    baseline_step_index=baseline_step_index,
                    file_size=file_size,
                )

            if file_size <= 0:
                return DeltaReadResult(ok=True, reason="empty", steps=[], file_size=0)

            window_lines: list[bytes] = []
            covered_baseline = False

            for idx_w, chunk_size in enumerate(TAIL_WINDOW_SIZES):
                read_len = min(file_size, chunk_size)
                at_start = read_len == file_size
                has_larger = idx_w < len(TAIL_WINDOW_SIZES) - 1
                f.seek(file_size - read_len)
                raw = f.read(read_len)

                raw_lines = raw.splitlines(keepends=True)
                tail_status, tail_reason = _check_tail_line_complete(
                    raw_lines, at_start=at_start, has_larger_window=has_larger
                )
                if tail_status == "expand":
                    continue
                if tail_status != "ok":
                    return DeltaReadResult(
                        ok=False,
                        reason=tail_reason,
                        file_size=file_size,
                        partial=(tail_reason == "partial_tail_writing"),
                    )

                window_lines = raw_lines if at_start else raw_lines[1:]
                parsed_steps = _parse_json_lines(window_lines)

                if at_start:
                    covered_baseline = True
                    break

                earliest_idx: int | None = None
                for st in parsed_steps:
                    idx = _valid_step_index(st)
                    if idx is not None:
                        earliest_idx = idx
                        break
                if earliest_idx is not None and earliest_idx <= baseline_step_index:
                    covered_baseline = True
                    break
    except OSError:
        return DeltaReadResult(ok=False, reason="transcript_unreadable")

    if not covered_baseline:
        return DeltaReadResult(
            ok=False,
            reason="delta_exceeds_window",
            file_size=file_size,
        )

    # Locate the first post-baseline line boundary and parse everything after it strictly.
    if baseline_step_index < 0:
        return _parse_strict_delta_lines(
            window_lines,
            baseline_step_index=baseline_step_index,
            file_size=file_size,
        )

    last_baseline_line_pos = -1
    first_post_baseline_pos = -1
    for i, raw_line in enumerate(window_lines):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(raw_line.rstrip(b"\r\n").decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            if first_post_baseline_pos >= 0:
                break
            continue
        if not isinstance(obj, dict):
            if first_post_baseline_pos >= 0:
                break
            continue
        idx = _valid_step_index(obj)
        if idx is None:
            if first_post_baseline_pos >= 0:
                break
            continue
        if idx <= baseline_step_index:
            if first_post_baseline_pos >= 0:
                break
            last_baseline_line_pos = i
        elif first_post_baseline_pos < 0:
            first_post_baseline_pos = i

    if last_baseline_line_pos >= 0:
        post_lines = window_lines[last_baseline_line_pos + 1 :]
    elif first_post_baseline_pos >= 0:
        post_lines = window_lines[first_post_baseline_pos:]
    else:
        post_lines = []

    return _parse_strict_delta_lines(
        post_lines,
        baseline_step_index=baseline_step_index,
        file_size=file_size,
    )


def read_transcript_baseline(transcript_path: str) -> tuple[int, int] | None:
    """Return (max_step_index, file_size) for a transcript, or None if unreadable/empty."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return None
    try:
        with open(transcript_path, "rb") as f:
            file_size = os.fstat(f.fileno()).st_size
            if file_size <= 0:
                return None
            for idx_w, chunk_size in enumerate(TAIL_WINDOW_SIZES):
                read_len = min(file_size, chunk_size)
                at_start = read_len == file_size
                has_larger = idx_w < len(TAIL_WINDOW_SIZES) - 1
                f.seek(file_size - read_len)
                raw = f.read(read_len)
                raw_lines = raw.splitlines(keepends=True)
                tail_status, _ = _check_tail_line_complete(
                    raw_lines, at_start=at_start, has_larger_window=has_larger
                )
                if tail_status == "expand":
                    continue
                if tail_status != "ok":
                    return None
                window_lines = raw_lines if at_start else raw_lines[1:]
                steps = _parse_json_lines(window_lines)
                max_idx = -1
                for st in steps:
                    idx = _valid_step_index(st)
                    if idx is not None and idx > max_idx:
                        max_idx = idx
                if max_idx >= 0 or at_start:
                    return (max_idx, file_size) if max_idx >= 0 else None
    except OSError:
        return None
    return None


def read_transcript_baseline_snapshot(transcript_path: str) -> BaselineSnapshot | None:
    """Return BaselineSnapshot(last_step_index, file_size, prefix_sha256) or None."""
    base = read_transcript_baseline(transcript_path)
    if base is None:
        return None
    last_idx, file_size = base
    prefix_sha256 = compute_file_prefix_sha256(transcript_path, file_size)
    if not prefix_sha256:
        return None
    return BaselineSnapshot(
        last_step_index=last_idx,
        file_size=file_size,
        prefix_sha256=prefix_sha256,
    )


def is_archived(
    store_root: str,
    cid: str,
    *,
    environ: dict[str, str] | None = None,
) -> bool | None:
    """Return True if archived, False if not archived, or None if invalid cid/pbtxt read failed (caller must skip)."""
    if not is_valid_conversation_id(cid):
        return None
    try:
        path = annotation_path_for(store_root, cid)
    except ValueError:
        return None
    if not os.path.exists(path):
        return False
    try:
        norm_root = winpath.normalize(ntpath.abspath(store_root.strip()))
        real_ann_root = winpath.normalize(ntpath.join(os.path.realpath(norm_root), "annotations"))
        real_ann = winpath.normalize(os.path.realpath(path))
        if not winpath.is_within(real_ann, real_ann_root) or winpath.is_same_path(real_ann, real_ann_root):
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError as exc:
        agc_log.get_logger("compact.store", environ).warning(
            "Failed to read annotation %s: %s", path, exc
        )
        return None
    return bool(_ARCHIVED_RE.search(content))
