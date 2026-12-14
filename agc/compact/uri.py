"""Windows file:// URI parsing for Antigravity workspace_uris.

Strictly decodes percent-escapes once (never delegates to url2pathname),
preserves UNC hosts, uppercases Windows drive letters, and rejects non-file
or malformed inputs.
"""

from __future__ import annotations

import json
import ntpath
import re
from urllib.parse import unquote, urlsplit

from agc.common import winpath

_DRIVE_PREFIX_RE = re.compile(r"^([A-Za-z]):(?:[\\/]|$)")


def file_uri_to_windows_path(uri: str) -> str | None:
    """Convert a single file:// URI to a normalized Windows path, or None if invalid."""
    if not isinstance(uri, str):
        return None
    raw = uri.strip()
    if not raw or "\x00" in raw:
        return None

    try:
        parts = urlsplit(raw)
    except ValueError:
        return None

    if parts.scheme.lower() != "file":
        return None

    netloc_raw = parts.netloc or ""
    path_raw = parts.path or ""

    try:
        netloc = unquote(netloc_raw, encoding="utf-8", errors="strict")
        path = unquote(path_raw, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return None

    if "\x00" in netloc or "\x00" in path:
        return None

    if netloc and netloc.lower() != "localhost":
        if "/" in netloc or "\\" in netloc or ":" in netloc:
            return None
        if not path or path == "/":
            return None
        win_tail = path.replace("/", "\\")
        if not win_tail.startswith("\\"):
            win_tail = "\\" + win_tail
        candidate = "\\\\" + netloc + win_tail
        if winpath.is_device_path(candidate):
            return None
        norm = ntpath.normpath(candidate)
        drive, _ = ntpath.splitdrive(norm)
        # Valid UNC must have \\server\share
        if not drive or not drive.startswith("\\\\") or drive.count("\\") < 3:
            return None
        return norm

    # Local file URI (empty netloc or localhost)
    if not path:
        return None

    trimmed = path
    if trimmed.startswith("/"):
        trimmed = trimmed[1:]

    match = _DRIVE_PREFIX_RE.match(trimmed)
    if not match:
        return None

    drive_letter = match.group(1).upper()
    rest = trimmed[2:]
    if not rest:
        rest = "\\"
    else:
        rest = rest.replace("/", "\\")
        if not rest.startswith("\\"):
            return None

    candidate = f"{drive_letter}:{rest}"
    if winpath.is_device_path(candidate):
        return None

    norm = ntpath.normpath(candidate)
    if len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha():
        norm = norm[0].upper() + norm[1:]
    if len(norm) == 2 and norm[1] == ":":
        norm += "\\"
    return norm


def parse_workspace_uris(raw: str | list[str] | None) -> list[str]:
    """Parse conversation_summaries.workspace_uris into valid Windows directory paths."""
    if raw is None:
        return []

    items: object
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return []
        try:
            items = json.loads(stripped)
        except (ValueError, TypeError):
            return []
    elif isinstance(raw, list):
        items = raw
    else:
        return []

    if not isinstance(items, list):
        return []

    results: list[str] = []
    for entry in items:
        if not isinstance(entry, str):
            continue
        parsed = file_uri_to_windows_path(entry)
        if parsed and parsed not in results:
            results.append(parsed)
    return results


def first_workspace_path(raw: str | list[str] | None) -> str | None:
    """Return the first valid Windows workspace path from workspace_uris, or None."""
    paths = parse_workspace_uris(raw)
    return paths[0] if paths else None
