"""Fail-open protocol helpers for PreToolUse and Stop hooks.

Hot-path safe: only imports json and sys.
"""

from __future__ import annotations

import json
import sys

_ALLOWED_PRETOOL_DECISIONS = frozenset({"deny", "force_ask"})
_MAX_REASON_LEN = 160


def emit_pretool_passthrough() -> None:
    """Represent a clean PreToolUse passthrough (0 bytes stdout, exit code 0)."""
    return None


def emit_pretool_decision(
    decision: str,
    rule_id: str,
    index: int,
    note: str,
) -> str:
    """Format a PreToolUse deny/force_ask JSON payload without echoing command text."""
    if decision not in _ALLOWED_PRETOOL_DECISIONS:
        raise ValueError(f"Unsupported PreToolUse decision: {decision!r}")
    idx = index if isinstance(index, int) and index >= 1 else 1
    rid = str(rule_id).strip() or "UNKNOWN"
    clean_note = " ".join(str(note).replace("\r", " ").replace("\n", " ").split())
    prefix = f"[agy-guard-compact] {rid} cmd#{idx}: "
    reason = prefix + clean_note
    if len(reason) > _MAX_REASON_LEN:
        reason = reason[: _MAX_REASON_LEN - 3].rstrip() + "..."
    return json.dumps(
        {"decision": decision, "reason": reason},
        ensure_ascii=False,
        separators=(",", ":"),
    )


def emit_stop_noop() -> str:
    """Return the Stop hook fallback JSON (empty object, no decision field)."""
    return "{}"


def write_utf8_line(payload: str | None) -> None:
    """Write a single UTF-8 JSON line to stdout if payload is non-empty; else write 0 bytes."""
    if not payload:
        return
    data = (payload + "\n").encode("utf-8")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(payload + "\n")
        sys.stdout.flush()
