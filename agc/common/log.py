"""Lazy rotating file logger for Module B (compact).

Do NOT import this module from the PreToolUse guardrail hot path.
"""

from __future__ import annotations

import ntpath
import os
from typing import TYPE_CHECKING

from agc.common import env as agc_env

if TYPE_CHECKING:
    import logging

_LOGGER_NAME = "agy-guard-compact"
_MAX_BYTES = 1024 * 1024  # 1 MiB
_BACKUP_COUNT = 3
_ATTACHED_PATH: str | None = None


def close_loggers() -> None:
    """Close and detach all file handlers managed by agc.common.log."""
    global _ATTACHED_PATH
    import logging

    logger = logging.getLogger(_LOGGER_NAME)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass
    _ATTACHED_PATH = None


def get_logger(
    name: str = _LOGGER_NAME,
    environ: dict[str, str] | None = None,
) -> "logging.Logger":
    """Return a lazily configured rotating logger (1 MiB x 3) under <state_dir>\\logs\\agc.log."""
    global _ATTACHED_PATH
    import logging
    import logging.handlers

    root_logger = logging.getLogger(_LOGGER_NAME)
    root_logger.setLevel(logging.INFO)
    root_logger.propagate = False

    try:
        sdir = agc_env.state_dir(environ)
        log_dir = ntpath.join(sdir, "logs")
        log_path = ntpath.join(log_dir, "agc.log")
    except Exception:
        if not root_logger.handlers:
            root_logger.addHandler(logging.NullHandler())
        return root_logger if name == _LOGGER_NAME else logging.getLogger(f"{_LOGGER_NAME}.{name}")

    if _ATTACHED_PATH != log_path:
        close_loggers()
        try:
            os.makedirs(log_dir, exist_ok=True)
            handler = logging.handlers.RotatingFileHandler(
                log_path,
                maxBytes=_MAX_BYTES,
                backupCount=_BACKUP_COUNT,
                encoding="utf-8",
                delay=True,
            )
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
            )
            root_logger.addHandler(handler)
            _ATTACHED_PATH = log_path
        except OSError:
            root_logger.addHandler(logging.NullHandler())
            _ATTACHED_PATH = None

    if not name or name == _LOGGER_NAME:
        return root_logger
    if name.startswith(_LOGGER_NAME + "."):
        return logging.getLogger(name)
    return logging.getLogger(f"{_LOGGER_NAME}.{name}")
