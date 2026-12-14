"""Two-stage windowless background worker spawning on Windows."""

from __future__ import annotations

from dataclasses import dataclass
import ntpath
import os
import subprocess
import sys

from agc.common import log as agc_log

DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
CREATE_NO_WINDOW = 0x08000000

PYTHONW_FLAGS_PRIMARY = (
    DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB
)
PYTHONW_FLAGS_FALLBACK = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
PYTHON_FALLBACK_FLAGS = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP


@dataclass(frozen=True)
class SpawnResult:
    """Metadata describing a spawned background worker process."""

    pid: int
    executable: str
    creationflags: int
    used_pythonw: bool
    degraded_no_breakaway: bool


def find_pythonw(python_exe: str | None = None) -> str | None:
    """Locate pythonw.exe sibling next to python_exe (defaulting to sys.executable)."""
    exe = python_exe or sys.executable
    if not exe:
        return None
    norm_exe = ntpath.abspath(exe)
    if ntpath.basename(norm_exe).lower() == "pythonw.exe":
        return norm_exe if os.path.isfile(norm_exe) else None
    cand = ntpath.join(ntpath.dirname(norm_exe), "pythonw.exe")
    if os.path.isfile(cand):
        return cand
    return None


def _detach_popen_handle(proc: subprocess.Popen[bytes]) -> None:
    """Release OS process handle on Windows so detached fire-and-forget spawns emit no ResourceWarning."""
    handle = getattr(proc, "_handle", None)
    if handle is not None and hasattr(handle, "Close"):
        try:
            handle.Close()
        except OSError:
            pass
    try:
        proc._child_created = False  # type: ignore[attr-defined]
    except AttributeError:
        pass


def spawn_worker(
    job_path: str,
    *,
    plugin_root: str | None = None,
    environ: dict[str, str] | None = None,
    python_exe: str | None = None,
    detach_handle: bool = True,
) -> SpawnResult:
    """Spawn agc/compact/worker.py detached and windowless.

    1. Prefer pythonw.exe with DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB.
    2. On OSError (e.g. job object disallows breakaway), retry once without CREATE_BREAKAWAY_FROM_JOB.
    3. If pythonw.exe is unavailable, fall back to python.exe with CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
       (never combining CREATE_NO_WINDOW with DETACHED_PROCESS).
    """
    env = dict(os.environ) if environ is None else dict(environ)
    root = (
        ntpath.abspath(plugin_root)
        if plugin_root
        else ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))
    )
    worker_script = ntpath.join(root, "agc", "compact", "worker.py")

    pythonw = find_pythonw(python_exe)
    logger = agc_log.get_logger("compact.spawn", env)

    if pythonw:
        cmd = [pythonw, "-I", "-B", worker_script, "--job", job_path]
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                cwd=root,
                env=env,
                creationflags=PYTHONW_FLAGS_PRIMARY,
            )
            pid = int(getattr(proc, "pid", 0) or 0)
            if detach_handle:
                _detach_popen_handle(proc)
            return SpawnResult(
                pid=pid,
                executable=pythonw,
                creationflags=PYTHONW_FLAGS_PRIMARY,
                used_pythonw=True,
                degraded_no_breakaway=False,
            )
        except OSError as exc:
            logger.warning(
                "Worker spawn with breakaway failed (%s); retrying without CREATE_BREAKAWAY_FROM_JOB",
                exc,
            )
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                cwd=root,
                env=env,
                creationflags=PYTHONW_FLAGS_FALLBACK,
            )
            pid = int(getattr(proc, "pid", 0) or 0)
            if detach_handle:
                _detach_popen_handle(proc)
            return SpawnResult(
                pid=pid,
                executable=pythonw,
                creationflags=PYTHONW_FLAGS_FALLBACK,
                used_pythonw=True,
                degraded_no_breakaway=True,
            )

    fallback_exe = ntpath.abspath(python_exe or sys.executable)
    cmd = [fallback_exe, "-I", "-B", worker_script, "--job", job_path]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        cwd=root,
        env=env,
        creationflags=PYTHON_FALLBACK_FLAGS,
    )
    pid = int(getattr(proc, "pid", 0) or 0)
    if detach_handle:
        _detach_popen_handle(proc)
    return SpawnResult(
        pid=pid,
        executable=fallback_exe,
        creationflags=PYTHON_FALLBACK_FLAGS,
        used_pythonw=False,
        degraded_no_breakaway=False,
    )
