"""Pure-string Windows path normalization and component comparison.

Hot-path safe: only imports os, re, and ntpath (no pathlib, no urllib).
"""

from __future__ import annotations

import ntpath
import os
import re

_PS_ENV_RE = re.compile(r"\$\{env:([^}]+)\}|\$env:([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_CMD_ENV_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_()-]*)%")
_HOME_VAR_RE = re.compile(r"\$\{HOME\}|\$HOME(?![A-Za-z0-9_])", re.IGNORECASE)
_UNEXPANDED_VAR_RE = re.compile(
    r"%[A-Za-z_][A-Za-z0-9_()-]*%|\$\(|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_:]*"
)
_EXT_DRIVE_RE = re.compile(r"^\\\\\?\\([A-Za-z]:(?:\\|$))")
_DRIVE_REL_RE = re.compile(r"^[A-Za-z]:(?![\\/])")


def _to_backslashes(p: str) -> str:
    return p.replace("/", "\\")


def is_device_path(p: str) -> bool:
    """Return True for Windows device/NT namespace paths (e.g. \\\\.\\, \\\\?\\GLOBALROOT)."""
    if not p:
        return False
    s = _to_backslashes(p)
    if s.startswith("\\\\.\\"):
        return True
    if s.startswith("\\\\?\\"):
        upper = s.upper()
        if upper.startswith("\\\\?\\UNC\\"):
            return False
        if _EXT_DRIVE_RE.match(s):
            return False
        return True
    return False


def is_unc(p: str) -> bool:
    """Return True for UNC network paths (\\\\server\\share or \\\\?\\UNC\\server\\share)."""
    if not p:
        return False
    s = _to_backslashes(p)
    if s.upper().startswith("\\\\?\\UNC\\"):
        return len(s) > 8
    if s.startswith("\\\\") and not s.startswith("\\\\.\\") and not s.startswith("\\\\?\\"):
        rest = s[2:]
        return bool(rest) and not rest.startswith("\\")
    return False


def is_drive_relative(p: str) -> bool:
    """Return True for drive-relative paths like 'C:foo' or 'C:'."""
    if not p:
        return False
    return bool(_DRIVE_REL_RE.match(p))


def expand_vars(s: str, env: dict[str, str] | None = None) -> str:
    """Expand Windows/PS/cmd environment variables and leading '~' using env."""
    if not s:
        return ""
    mapping = os.environ if env is None else env
    ci = {k.upper(): v for k, v in mapping.items() if isinstance(k, str) and isinstance(v, str)}

    out = s
    if out == "~" or out.startswith("~/") or out.startswith("~\\"):
        home = ci.get("USERPROFILE") or ci.get("HOME")
        if home:
            out = home + out[1:]

    def _repl_ps(m: re.Match[str]) -> str:
        name = (m.group(1) or m.group(2) or "").upper()
        return ci[name] if name in ci else m.group(0)

    out = _PS_ENV_RE.sub(_repl_ps, out)

    def _repl_cmd(m: re.Match[str]) -> str:
        name = m.group(1).upper()
        return ci[name] if name in ci else m.group(0)

    out = _CMD_ENV_RE.sub(_repl_cmd, out)

    home_val = ci.get("HOME") or ci.get("USERPROFILE")
    if home_val:
        out = _HOME_VAR_RE.sub(lambda _: home_val, out)

    return out


def has_unexpanded_vars(s: str) -> bool:
    """Return True if s still contains unexpanded env vars, PS vars, subexpressions, or '~'."""
    if not s:
        return False
    if s == "~" or s.startswith("~/") or s.startswith("~\\"):
        return True
    return bool(_UNEXPANDED_VAR_RE.search(s))


def normalize(p: str) -> str:
    """Normalize a Windows path string without touching the filesystem."""
    if not p:
        return ""
    s = _to_backslashes(p)
    if is_device_path(s):
        return s

    upper = s.upper()
    if upper.startswith("\\\\?\\UNC\\"):
        s = "\\\\" + s[8:]
    elif _EXT_DRIVE_RE.match(s):
        s = s[4:]

    norm = ntpath.normpath(s)
    if len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha():
        norm = norm[0].upper() + norm[1:]

    if is_unc(norm) and norm.endswith("\\"):
        drive, rest = ntpath.splitdrive(norm)
        if rest in ("", "\\"):
            norm = drive

    return norm


def components(p: str) -> tuple[str, ...]:
    """Return case-normalized Windows path components for exact prefix comparisons."""
    if not p:
        return ()
    norm = normalize(p)
    if not norm:
        return ()
    if is_device_path(norm):
        return (norm.lower(),)

    drive, rest = ntpath.splitdrive(norm)
    drive_l = drive.lower()
    if drive_l:
        if drive_l.startswith("\\\\"):
            anchor = drive_l
        elif rest.startswith("\\"):
            anchor = drive_l + "\\"
        else:
            anchor = drive_l
        tail = [part.lower() for part in rest.split("\\") if part]
        return (anchor, *tail)

    if rest.startswith("\\"):
        tail = [part.lower() for part in rest.split("\\") if part]
        return ("\\", *tail)

    tail = [part.lower() for part in rest.split("\\") if part]
    return tuple(tail)


def is_same_path(a: str, b: str) -> bool:
    """Return True when two paths resolve to the exact same normalized components."""
    ca = components(a)
    if not ca:
        return False
    return ca == components(b)


def is_within(child: str, root: str) -> bool:
    """Return True iff child equals root or is inside root by path components."""
    cc = components(child)
    rc = components(root)
    if not cc or not rc:
        return False
    return len(cc) >= len(rc) and cc[: len(rc)] == rc
