"""Windows non-blocking cross-process file lock using msvcrt.locking with same-thread reentrancy."""

from __future__ import annotations

from dataclasses import dataclass
import errno
import msvcrt
import ntpath
import os
import threading
from typing import Any

from agc.common import env as agc_env
from agc.common import log as agc_log

_CONTENTION_ERRNOS = frozenset({errno.EACCES, errno.EAGAIN, errno.EDEADLK})


@dataclass
class _HeldLockEntry:
    fd: int
    owner_tid: int
    count: int


_REGISTRY_LOCK = threading.Lock()
_HELD_LOCKS: dict[str, _HeldLockEntry] = {}


def default_lock_path(environ: dict[str, str] | None = None) -> str:
    """Return the default global compaction lock path under <state_dir>."""
    return ntpath.join(agc_env.state_dir(environ), "agc.lock")


class FileLock:
    """Non-blocking exclusive cross-process file lock with safe same-thread reentrancy."""

    def __init__(
        self,
        lock_path: str | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._environ = environ
        resolved = lock_path if lock_path else default_lock_path(environ)
        self.lock_path = agc_env.assert_not_real_root(resolved, environ)
        self._fd: int | None = None
        self._norm_path: str | None = None
        self._acquired: bool = False

    @property
    def acquired(self) -> bool:
        return self._acquired

    def acquire(self) -> bool:
        """Attempt non-blocking lock acquisition. Returns True iff lock was acquired."""
        if self._acquired:
            return True

        norm_path = os.path.normcase(os.path.abspath(self.lock_path))
        tid = threading.get_ident()

        with _REGISTRY_LOCK:
            existing = _HELD_LOCKS.get(norm_path)
            if existing is not None:
                if existing.owner_tid == tid:
                    existing.count += 1
                    self._fd = existing.fd
                    self._norm_path = norm_path
                    self._acquired = True
                    return True
                return False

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

            _HELD_LOCKS[norm_path] = _HeldLockEntry(fd=fd, owner_tid=tid, count=1)
            self._fd = fd
            self._norm_path = norm_path
            self._acquired = True
            return True

    def release(self) -> None:
        """Release one reentrant lock reference; unlock and close OS fd only when refcount hits zero."""
        if not self._acquired:
            return
        norm_path = self._norm_path
        self._acquired = False
        self._fd = None
        self._norm_path = None
        if norm_path is None:
            return

        fd_to_close: int | None = None
        with _REGISTRY_LOCK:
            entry = _HELD_LOCKS.get(norm_path)
            if entry is None:
                return
            entry.count -= 1
            if entry.count > 0:
                return
            _HELD_LOCKS.pop(norm_path, None)
            fd_to_close = entry.fd

        if fd_to_close is not None:
            try:
                try:
                    os.lseek(fd_to_close, 0, os.SEEK_SET)
                    msvcrt.locking(fd_to_close, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            finally:
                try:
                    os.close(fd_to_close)
                except OSError:
                    pass

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


GlobalLock = FileLock
