"""Scheduled task entrypoint for idle and Stop-job fallback compaction."""

from __future__ import annotations

import ntpath
import sys


def _bootstrap() -> str:
    root = ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__)))
    if root and root not in sys.path:
        sys.path.insert(0, root)
    return root


def main() -> int:
    try:
        root = _bootstrap()
        from agc.common import log as agc_log
        from agc.compact.scan import main as scan_main

        try:
            return scan_main(sys.argv[1:], plugin_root=root)
        finally:
            agc_log.close_loggers()
    except BaseException:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
