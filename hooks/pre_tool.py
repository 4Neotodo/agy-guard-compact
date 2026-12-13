"""Thin PreToolUse hook entrypoint (fail-open: 0 bytes stdout on passthrough/error)."""

from __future__ import annotations

import os
import sys

_MAX_STDIN_BYTES = 8 * 1024 * 1024


def _bootstrap() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root and root not in sys.path:
        sys.path.insert(0, root)


def _read_stdin_utf8() -> str | None:
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        raw = buf.read(_MAX_STDIN_BYTES + 1)
        if len(raw) > _MAX_STDIN_BYTES:
            return None
        return raw.decode("utf-8", "replace")
    text = sys.stdin.read(_MAX_STDIN_BYTES + 1)
    if len(text) > _MAX_STDIN_BYTES:
        return None
    return text


def _run() -> int:
    _bootstrap()
    stdin_text = _read_stdin_utf8()
    if not stdin_text or not stdin_text.strip():
        return 0
    from agc.common.failopen import write_utf8_line
    from agc.guard.engine import main as guard_main

    out = guard_main(stdin_text, dict(os.environ))
    if isinstance(out, str) and out:
        write_utf8_line(out)
    return 0


def main() -> int:
    try:
        return _run()
    except BaseException:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
