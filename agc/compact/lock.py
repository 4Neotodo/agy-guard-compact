"""Windows non-blocking cross-process file lock using msvcrt.locking."""

from __future__ import annotations

import errno
import msvcrt
import ntpath
import os
from typing import Any

from agc.common import env as agc_env
from agc.common import log as agc_log

_CONTENTION_ERRNOS = frozenset({errno.EACCES, errno.EAGAIN, errno.EDEADLK})


def default_lock_path(environ: dict[str, str] | None = None) -> str:
    """Return the default global compaction lock path under <state_dir>."""
    return ntpath.join(agc_env.state_dir(environ), "agc.lock")


class FileLock:
    """Non-blocking exclusive file lock backed by msvcrt.locking on Windows."""

    def __init__(
        self,
        lock_path: str | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._environ = environ
        resolved = lock_path if lock_path else default_lock_path(environ)
        self.lock_path = agc_env.assert_not_real_root(resolved, environ)
        self._fd: int | None = None
        self._acquired: bool = False

    @property
    def acquired(self) -> bool:
        return self._acquired

    def acquire(self) -> bool:
        """Attempt non-blocking lock acquisition. Returns True iff lock was acquired."""
        if self._acquired:
            return True

        parent = ntpath.dirname(self.lock_path)
        try:
            if parent:
                os.makedirs(parent, exist_ok=True)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
            fd = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            agc_log.get_logger("compact.lock", self._environ).warning(
                "Unable to open lock file %s: %s", self.lock_path, exc
            )
            return False

        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            try:
                os.close(fd)
            except OSError:
                pass
            if isinstance(exc, PermissionError) or exc.errno in _CONTENTION_ERRNOS:
                return False
            agc_log.get_logger("compact.lock", self._environ).warning(
                "Lock acquisition failed on %s: %s", self.lock_path, exc
            )
            return False

        self._fd = fd
        self._acquired = True
        return True

    def release(self) -> None:
        """Release the lock if held and always close the file descriptor."""
        fd = self._fd
        was_acquired = self._acquired
        self._fd = None
        self._acquired = False
        if fd is None:
            return
        try:
            if was_acquired:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()
