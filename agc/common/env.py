"""Environment variable readers, defaults, and test-mode real-root assertions.

Hot-path safe: only imports os, ntpath, and agc.common.winpath.
"""

from __future__ import annotations

import ntpath
import os

from agc.common import winpath

DEFAULT_IMMEDIATE_TOKENS = 400000
DEFAULT_IDLE_TOKENS = 150000
DEFAULT_IDLE_MIN_SEC = 900
DEFAULT_IDLE_MAX_SEC = 0
DEFAULT_STOP_DELAY_SEC = 3
DEFAULT_JOB_TTL_SEC = 600
DEFAULT_VERIFY_STABLE_SEC = 5
DEFAULT_COOLDOWN_SEC = 1800
DEFAULT_COMPACT_TIMEOUT_SEC = 240
DEFAULT_VERIFY_TIMEOUT_SEC = 120

_TRUTHY = frozenset({"1", "true", "yes", "on"})

_REGISTERED_REAL_HOMES: list[str] = []
_REGISTERED_REAL_LOCALAPPDATAS: list[str] = []


def _is_truthy(val: str | None) -> bool:
    if val is None:
        return False
    return val.strip().lower() in _TRUTHY


def _capture_import_roots() -> tuple[str | None, str | None]:
    if _is_truthy(os.environ.get("AGC_TEST_MODE")):
        return None, None
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or os.path.expanduser("~")
    la = os.environ.get("LOCALAPPDATA")
    if not la and home:
        la = ntpath.join(home, "AppData", "Local")
    return (
        winpath.normalize(ntpath.abspath(home)) if home else None,
        winpath.normalize(ntpath.abspath(la)) if la else None,
    )


_IMPORT_REAL_HOME, _IMPORT_REAL_LOCALAPPDATA = _capture_import_roots()


def register_real_roots(
    real_home: str | None = None,
    real_localappdata: str | None = None,
) -> None:
    """Register real host roots captured before test environment isolation."""
    if real_home:
        norm = winpath.normalize(ntpath.abspath(real_home))
        if norm not in _REGISTERED_REAL_HOMES:
            _REGISTERED_REAL_HOMES.append(norm)
    if real_localappdata:
        norm = winpath.normalize(ntpath.abspath(real_localappdata))
        if norm not in _REGISTERED_REAL_LOCALAPPDATAS:
            _REGISTERED_REAL_LOCALAPPDATAS.append(norm)


def _get_env(environ: dict[str, str] | None) -> dict[str, str] | os._Environ[str]:
    return os.environ if environ is None else environ


def is_test_mode(environ: dict[str, str] | None = None) -> bool:
    """Return True when AGC_TEST_MODE is enabled."""
    env = _get_env(environ)
    return _is_truthy(env.get("AGC_TEST_MODE"))


def int_env(name: str, default: int, environ: dict[str, str] | None = None) -> int:
    """Read an integer environment variable, falling back to default on missing/invalid."""
    env = _get_env(environ)
    raw = env.get(name)
    if raw is None:
        return default
    raw_s = raw.strip()
    if not raw_s:
        return default
    try:
        return int(raw_s)
    except (ValueError, TypeError):
        return default


def bool_env(name: str, default: bool = False, environ: dict[str, str] | None = None) -> bool:
    """Read a boolean flag environment variable."""
    env = _get_env(environ)
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in _TRUTHY:
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def str_env(name: str, default: str = "", environ: dict[str, str] | None = None) -> str:
    """Read a trimmed string environment variable."""
    env = _get_env(environ)
    raw = env.get(name)
    if raw is None:
        return default
    val = raw.strip()
    return val if val else default


def _collect_real_roots(environ: dict[str, str] | None) -> tuple[list[str], list[str]]:
    env = _get_env(environ)
    homes: list[str] = list(_REGISTERED_REAL_HOMES)
    las: list[str] = list(_REGISTERED_REAL_LOCALAPPDATAS)
    if _IMPORT_REAL_HOME and _IMPORT_REAL_HOME not in homes:
        homes.append(_IMPORT_REAL_HOME)
    if _IMPORT_REAL_LOCALAPPDATA and _IMPORT_REAL_LOCALAPPDATA not in las:
        las.append(_IMPORT_REAL_LOCALAPPDATA)

    env_rh = env.get("AGC_TEST_REAL_HOME")
    if env_rh and env_rh.strip():
        norm = winpath.normalize(ntpath.abspath(env_rh.strip()))
        if norm not in homes:
            homes.append(norm)
    env_rla = env.get("AGC_TEST_REAL_LOCALAPPDATA")
    if env_rla and env_rla.strip():
        norm = winpath.normalize(ntpath.abspath(env_rla.strip()))
        if norm not in las:
            las.append(norm)
    return homes, las


def assert_not_real_root(path: str, environ: dict[str, str] | None = None) -> str:
    """In AGC_TEST_MODE=1, raise RuntimeError if path lands in a protected real host root."""
    if not path or not is_test_mode(environ):
        return path

    homes, las = _collect_real_roots(environ)
    if not homes and not las:
        return path

    exact_forbidden: list[str] = []
    subtree_forbidden: list[str] = []
    for rh in homes:
        exact_forbidden.append(rh)
        subtree_forbidden.append(ntpath.join(rh, ".gemini"))
        subtree_forbidden.append(ntpath.join(rh, ".claude"))
        subtree_forbidden.append(ntpath.join(rh, ".codex"))
    for rla in las:
        exact_forbidden.append(rla)
        subtree_forbidden.append(ntpath.join(rla, "agy-guard-compact"))
        subtree_forbidden.append(ntpath.join(rla, "agy"))

    candidates = [winpath.normalize(ntpath.abspath(path))]
    if not winpath.is_unc(path) and not winpath.is_device_path(path):
        try:
            real_p = os.path.realpath(path)
            norm_real = winpath.normalize(real_p)
            if norm_real and norm_real not in candidates:
                candidates.append(norm_real)
        except OSError:
            pass

    for cand in candidates:
        for exact in exact_forbidden:
            if winpath.is_same_path(cand, exact):
                raise RuntimeError(
                    f"AGC_TEST_MODE isolation violation: path equals real host root ({cand})"
                )
        for sub in subtree_forbidden:
            if winpath.is_within(cand, sub):
                raise RuntimeError(
                    f"AGC_TEST_MODE isolation violation: path is inside real host root ({cand})"
                )
    return path


def _user_home(environ: dict[str, str] | None = None) -> str:
    env = _get_env(environ)
    home = env.get("USERPROFILE") or env.get("HOME")
    if home and home.strip():
        return winpath.normalize(ntpath.abspath(home.strip()))
    return winpath.normalize(ntpath.abspath(os.path.expanduser("~")))


def gemini_dir(environ: dict[str, str] | None = None) -> str:
    """Resolve the Antigravity config root (AGC_GEMINI_DIR or %USERPROFILE%\\.gemini)."""
    env = _get_env(environ)
    raw = env.get("AGC_GEMINI_DIR")
    if raw and raw.strip():
        res = winpath.normalize(ntpath.abspath(raw.strip()))
    else:
        res = winpath.normalize(ntpath.join(_user_home(environ), ".gemini"))
    return assert_not_real_root(res, environ)


def state_dir(environ: dict[str, str] | None = None) -> str:
    """Resolve agy-guard-compact state directory (AGC_STATE_DIR or %LOCALAPPDATA%\\agy-guard-compact)."""
    env = _get_env(environ)
    raw = env.get("AGC_STATE_DIR")
    if raw and raw.strip():
        res = winpath.normalize(ntpath.abspath(raw.strip()))
    else:
        la = env.get("LOCALAPPDATA")
        if la and la.strip():
            base = winpath.normalize(ntpath.abspath(la.strip()))
        else:
            base = winpath.normalize(ntpath.join(_user_home(environ), "AppData", "Local"))
        res = winpath.normalize(ntpath.join(base, "agy-guard-compact"))
    return assert_not_real_root(res, environ)
