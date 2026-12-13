"""Thin Stop hook entrypoint (fail-open: always emits '{}' with exit code 0)."""

from __future__ import annotations

import os
import sys

_MAX_STDIN_BYTES = 8 * 1024 * 1024


def _bootstrap() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root and root not in sys.path:
        sys.path.insert(0, root)


def _read_stdin_utf8() -> str:
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        raw = buf.read(_MAX_STDIN_BYTES + 1)
        if len(raw) > _MAX_STDIN_BYTES:
            return ""
        return raw.decode("utf-8", "replace")
    text = sys.stdin.read(_MAX_STDIN_BYTES + 1)
    if len(text) > _MAX_STDIN_BYTES:
        return ""
    return text


def _emit_fallback() -> None:
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(b"{}\n")
        buf.flush()
    else:
        sys.stdout.write("{}\n")
        sys.stdout.flush()


def _run() -> int:
    _bootstrap()
    stdin_text = _read_stdin_utf8()
    from agc.common.failopen import emit_stop_noop, write_utf8_line
    from agc.compact.stop_hook import main as stop_main

    out = stop_main(stdin_text, dict(os.environ))
    write_utf8_line(out if isinstance(out, str) and out.strip() else emit_stop_noop())
    return 0


def main() -> int:
    try:
        return _run()
    except BaseException:
        try:
            _emit_fallback()
        except BaseException:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
