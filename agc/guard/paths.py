"""Path resolution, safe-root authorization, critical-path protection, and junction checks.

Hot-path safe: only imports ntpath, os, re, agc.common.env, and agc.common.winpath.
"""

from __future__ import annotations

import ntpath
import os
import re

from agc.common import env as agc_env
from agc.common import winpath

_ABS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WILDCARD_RE = re.compile(r"[*?]")
_POSIX_WSL_MNT_RE = re.compile(r"^/mnt/([A-Za-z])(?:/(.*))?$")
_DOTDOT_SEG_RE = re.compile(r"(?:^|[\\/])\.\.(?:$|[\\/])")
_PS_FILESYSTEM_PROVIDER_RE = re.compile(
    r"^(?:Microsoft\.PowerShell\.Core\\)?FileSystem::", re.IGNORECASE
)
DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
_CONFIRMED_LOCAL_DRIVE_TYPES = frozenset({DRIVE_REMOVABLE, DRIVE_FIXED})
_CMD_LOOP_VAR_RE = re.compile(r"%%?(?:~[A-Za-z0-9_$:]*)?[A-Za-z0-9*]")


class TargetAssessment:
    __slots__ = ("kind", "resolved")

    def __init__(self, kind: str, resolved: str = "") -> None:
        # kind: "critical" | "outside" | "safe_root" | "unresolved" | "safe_inside"
        self.kind = kind
        self.resolved = resolved


class CriticalPaths:
    __slots__ = ("exact", "subtrees", "scratch_roots", "sys_drive_anchor")

    def __init__(
        self,
        exact: list[str],
        subtrees: list[str],
        scratch_roots: list[str],
        sys_drive_anchor: str,
    ) -> None:
        self.exact = exact
        self.subtrees = subtrees
        self.scratch_roots = scratch_roots
        self.sys_drive_anchor = sys_drive_anchor


def _env_ci(environ: dict[str, str]) -> dict[str, str]:
    return {
        k.upper(): v
        for k, v in environ.items()
        if isinstance(k, str) and isinstance(v, str) and v.strip()
    }


def _norm_if_abs_local(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip()
    if not s or winpath.is_unc(s) or winpath.is_device_path(s) or winpath.is_drive_relative(s):
        return None
    if not _ABS_DRIVE_RE.match(s):
        return None
    return winpath.normalize(s)


def strip_ps_provider_prefix(p: str) -> str:
    """Strip PowerShell FileSystem:: provider prefix (case-insensitive)."""
    if not p or "::" not in p:
        return p
    return _PS_FILESYSTEM_PROVIDER_RE.sub("", p)


def _drive_root_from_path(p: str) -> str | None:
    """Extract 'X:\\' drive root from an absolute local drive path, or None."""
    if not p:
        return None
    s = strip_ps_provider_prefix(p.strip()).replace("/", "\\")
    if s.startswith("\\\\?\\") and len(s) >= 6 and s[4].isalpha() and s[5] == ":":
        return s[4].upper() + ":\\"
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        return s[0].upper() + ":\\"
    return None


def _get_drive_type(drive_root: str) -> int:
    """Lazily query kernel32.GetDriveTypeW without touching files on the target drive."""
    if os.name != "nt":
        return DRIVE_FIXED
    try:
        import ctypes

        get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
        return int(get_drive_type(drive_root))
    except Exception:
        return DRIVE_UNKNOWN


def _cached_drive_type(path: str, cache: dict[str, int] | None = None) -> int | None:
    """Return cached Windows drive type for path's drive root, or None if not a drive path."""
    root = _drive_root_from_path(path)
    if not root:
        return None
    if cache is not None and root in cache:
        val = cache[root]
        return val if isinstance(val, int) and not isinstance(val, bool) else (DRIVE_REMOTE if val else DRIVE_FIXED)
    dtype = _get_drive_type(root)
    if cache is not None:
        cache[root] = dtype
    return dtype


def is_remote_drive(path: str, cache: dict[str, int] | None = None) -> bool:
    """Return True if path resides on a Windows mapped network drive (DRIVE_REMOTE == 4)."""
    return _cached_drive_type(path, cache) == DRIVE_REMOTE


def is_confirmed_local_drive(path: str, cache: dict[str, int] | None = None) -> bool:
    """Return True iff GetDriveTypeW confirms a local fixed or removable drive (2 or 3).

    Any unknown (0), error, missing root (1), remote (4), or other unconfirmed drive returns False
    so no lexists/realpath I/O is ever performed on it and it is excluded from safe roots.
    """
    dtype = _cached_drive_type(path, cache)
    return dtype in _CONFIRMED_LOCAL_DRIVE_TYPES


def _realpath_nearest_ancestor(path: str, drive_cache: dict[str, int] | None = None) -> str:
    """Resolve symlinks/junctions using the nearest existing ancestor (confirmed local drives only)."""
    norm = winpath.normalize(path)
    if (
        not norm
        or winpath.is_unc(norm)
        or winpath.is_device_path(norm)
        or not is_confirmed_local_drive(norm, drive_cache)
    ):
        return norm

    tail_parts: list[str] = []
    cur = norm
    while True:
        try:
            if os.path.lexists(cur):
                real_base = winpath.normalize(os.path.realpath(cur))
                if winpath.is_same_path(real_base, cur):
                    is_junc = getattr(os.path, "isjunction", None)
                    if (is_junc is not None and is_junc(cur)) or os.path.islink(cur):
                        try:
                            link_tgt = os.readlink(cur)
                            if link_tgt:
                                real_base = winpath.normalize(link_tgt)
                        except OSError:
                            pass
                if tail_parts:
                    tail_parts.reverse()
                    return winpath.normalize(ntpath.join(real_base, *tail_parts))
                return real_base
        except OSError:
            return norm

        parent, leaf = ntpath.split(cur)
        if not leaf or parent == cur:
            return norm
        tail_parts.append(leaf)
        cur = parent


def _add_unique(lst: list[str], p: str | None) -> None:
    if not p:
        return
    cp = winpath.components(p)
    if not cp:
        return
    for existing in lst:
        if winpath.components(existing) == cp:
            return
    lst.append(p)


def build_critical_paths(
    environ: dict[str, str],
    include_realpath: bool = False,
    remote_cache: dict[str, int] | None = None,
) -> CriticalPaths:
    """Build critical path tables (pure string by default; zero filesystem I/O unless requested)."""
    ci = _env_ci(environ)
    sys_drive = ci.get("SYSTEMDRIVE", "C:").strip().rstrip("\\/")
    if len(sys_drive) == 2 and sys_drive[1] == ":" and sys_drive[0].isalpha():
        sys_drive = sys_drive[0].upper() + ":"
    else:
        sys_drive = "C:"
    sys_drive_anchor = sys_drive.lower() + "\\"

    exact: list[str] = []
    subtrees: list[str] = []
    scratch_roots: list[str] = []

    _add_unique(exact, winpath.normalize(sys_drive + "\\Users"))
    _add_unique(exact, winpath.normalize("C:\\Users"))

    homes: list[str] = []
    for k in ("USERPROFILE", "HOME"):
        hp = _norm_if_abs_local(ci.get(k))
        if hp:
            _add_unique(homes, hp)
            _add_unique(exact, hp)
            if include_realpath and is_confirmed_local_drive(hp, remote_cache):
                rp = _realpath_nearest_ancestor(hp, remote_cache)
                if rp and rp != hp:
                    _add_unique(homes, rp)
                    _add_unique(exact, rp)

    for k in ("APPDATA", "LOCALAPPDATA"):
        ap = _norm_if_abs_local(ci.get(k))
        if ap:
            _add_unique(exact, ap)
            if include_realpath and is_confirmed_local_drive(ap, remote_cache):
                rp = _realpath_nearest_ancestor(ap, remote_cache)
                if rp and rp != ap:
                    _add_unique(exact, rp)

    for base in (
        sys_drive + "\\Windows",
        "C:\\Windows",
        ci.get("SYSTEMROOT"),
        ci.get("WINDIR"),
        sys_drive + "\\Program Files",
        "C:\\Program Files",
        sys_drive + "\\Program Files (x86)",
        "C:\\Program Files (x86)",
        ci.get("PROGRAMFILES"),
        ci.get("PROGRAMFILES(X86)"),
        ci.get("PROGRAMW6432"),
        sys_drive + "\\ProgramData",
        "C:\\ProgramData",
        ci.get("PROGRAMDATA"),
    ):
        np = _norm_if_abs_local(base)
        if np:
            _add_unique(subtrees, np)

    primary_home = _norm_if_abs_local(ci.get("USERPROFILE") or ci.get("HOME"))
    if primary_home:
        sr = winpath.normalize(ntpath.join(primary_home, ".gemini", "antigravity", "scratch"))
        _add_unique(scratch_roots, sr)
        if include_realpath and is_confirmed_local_drive(sr, remote_cache):
            rsr = _realpath_nearest_ancestor(sr, remote_cache)
            if rsr and rsr != sr:
                _add_unique(scratch_roots, rsr)

    for hp in homes:
        for dot in (".gemini", ".ssh", ".claude", ".codex"):
            _add_unique(subtrees, winpath.normalize(ntpath.join(hp, dot)))

    return CriticalPaths(exact, subtrees, scratch_roots, sys_drive_anchor)


def _is_in_scratch(norm_path: str, crit: CriticalPaths) -> bool:
    for sr in crit.scratch_roots:
        if winpath.is_within(norm_path, sr):
            return True
    return False


def is_drive_root(norm_path: str) -> bool:
    comps = winpath.components(norm_path)
    return len(comps) == 1 and comps[0].endswith(":\\")


def is_critical_path(norm_path: str, crit: CriticalPaths) -> bool:
    """Return True if normalized Windows path hits D-CRIT exact or subtree tables."""
    if not norm_path:
        return False
    comps = winpath.components(norm_path)
    if not comps:
        return False

    # Any drive root X:\
    if len(comps) == 1 and comps[0].endswith(":\\"):
        return True

    # Exact critical paths
    for ep in crit.exact:
        if winpath.is_same_path(norm_path, ep):
            return True

    # Authorized scratch root inside %USERPROFILE%\.gemini\antigravity\scratch
    # (deleting scratch itself still triggers A-ROOT; paths elsewhere in .gemini trigger D-CRIT)
    if _is_in_scratch(norm_path, crit):
        return False

    # C:\Program Files*\** pattern on system drive or C:
    if len(comps) >= 2 and comps[0] in (crit.sys_drive_anchor, "c:\\"):
        if comps[1].startswith("program files"):
            return True

    # Subtree critical paths
    for sp in crit.subtrees:
        if winpath.is_within(norm_path, sp):
            return True

    return False


def _is_too_broad_or_critical_root(norm_path: str, crit: CriticalPaths) -> bool:
    """Return True if candidate safe root equals or is an ancestor of any critical path,
    or falls inside a critical subtree (except scratch).
    """
    if not norm_path:
        return True
    if is_drive_root(norm_path):
        return True
    if is_critical_path(norm_path, crit):
        return True

    for ep in crit.exact:
        if winpath.is_within(ep, norm_path):
            return True
    for sp in crit.subtrees:
        if winpath.is_within(sp, norm_path):
            return True

    return False


def compute_safe_roots(
    workspace_paths: list[str],
    event_cwd: str | None,
    environ: dict[str, str],
) -> list[str]:
    """Compute authorized safe roots strictly from trusted host fields and fixed temp/scratch roots.

    Pure string (zero filesystem I/O). Model-supplied Cwd/cwd MUST NEVER be passed here.
    """
    crit = build_critical_paths(environ, include_realpath=False)
    ci = _env_ci(environ)
    candidates: list[str] = []

    if workspace_paths:
        candidates.extend(workspace_paths)
    elif event_cwd:
        candidates.append(event_cwd)

    for k in ("TEMP", "TMP"):
        v = ci.get(k)
        if v:
            candidates.append(v)

    for sr in crit.scratch_roots:
        candidates.append(sr)

    extra = agc_env.str_env("AGC_EXTRA_SAFE_ROOTS", "", environ)
    if extra:
        for part in extra.split(";"):
            p = part.strip()
            if p:
                candidates.append(p)

    safe_roots: list[str] = []
    drive_cache: dict[str, int] = {}
    for raw in candidates:
        expanded = strip_ps_provider_prefix(winpath.expand_vars(raw, environ).strip())
        if (
            not expanded
            or winpath.has_unexpanded_vars(expanded)
            or winpath.is_unc(expanded)
            or winpath.is_device_path(expanded)
            or winpath.is_drive_relative(expanded)
        ):
            continue
        if not _ABS_DRIVE_RE.match(expanded):
            continue
        norm = winpath.normalize(expanded)
        if not is_confirmed_local_drive(norm, drive_cache):
            continue
        if _is_too_broad_or_critical_root(norm, crit):
            continue
        _add_unique(safe_roots, norm)

    return safe_roots


def _resolve_real_safe_roots(
    safe_roots: list[str],
    crit_real: CriticalPaths,
    remote_cache: dict[str, int] | None = None,
) -> list[str]:
    """Resolve confirmed local safe roots via nearest existing ancestor for realpath comparison."""
    real_roots: list[str] = []
    for root in safe_roots:
        if not is_confirmed_local_drive(root, remote_cache):
            continue
        real_norm = _realpath_nearest_ancestor(root, remote_cache)
        if not _is_too_broad_or_critical_root(real_norm, crit_real):
            _add_unique(real_roots, real_norm)
    return real_roots


def _strip_wildcard_to_static_prefix(path_str: str) -> tuple[str, bool]:
    """Split a path containing wildcards into its static directory prefix before the first wildcard."""
    if not _WILDCARD_RE.search(path_str):
        return path_str, False

    s = path_str.replace("/", "\\")
    first_wc = len(s)
    for ch in ("*", "?"):
        idx = s.find(ch)
        if idx != -1 and idx < first_wc:
            first_wc = idx

    before = s[:first_wc]
    last_sep = before.rfind("\\")
    if last_sep == -1:
        return ".", True
    prefix = before[: last_sep + 1]
    if len(prefix) == 3 and prefix[1] == ":" and prefix[2] == "\\":
        return prefix, True
    return prefix.rstrip("\\") or "\\", True


def _is_safe_root_or_git(norm_path: str, safe_roots: list[str]) -> bool:
    for root in safe_roots:
        if winpath.is_same_path(norm_path, root):
            return True
        git_dir = winpath.normalize(ntpath.join(root, ".git"))
        if winpath.is_within(norm_path, git_dir):
            return True
    return False


def _is_within_any(norm_path: str, safe_roots: list[str]) -> bool:
    for root in safe_roots:
        if winpath.is_within(norm_path, root):
            return True
    return False


def _check_unfolded_dotdot_escape(
    raw_joined: str,
    real_safe_roots: list[str],
    crit_real: CriticalPaths,
    remote_cache: dict[str, int] | None = None,
) -> TargetAssessment | None:
    """Inspect intermediate segments before '..' to detect junction + '..' escapes."""
    s = raw_joined.replace("/", "\\")
    if not _DOTDOT_SEG_RE.search(s):
        return None
    drive, rest = ntpath.splitdrive(s)
    if not drive:
        return None
    parts = [p for p in rest.split("\\") if p and p != "."]
    cur = drive + "\\"
    for part in parts:
        if part == "..":
            real_cur = _realpath_nearest_ancestor(cur, remote_cache)
            cur = winpath.normalize(ntpath.join(real_cur, ".."))
        else:
            cur = winpath.normalize(ntpath.join(cur, part))
    if is_critical_path(cur, crit_real):
        return TargetAssessment("critical", cur)
    if not _is_within_any(cur, real_safe_roots):
        return TargetAssessment("outside", cur)
    if _is_safe_root_or_git(cur, real_safe_roots):
        return TargetAssessment("safe_root", cur)
    return None


def _translate_posix_target(raw: str) -> tuple[str | None, str | None]:
    """Handle POSIX-specific targets like '/', '/*', '/mnt/c/...', '/etc/...'."""
    s = raw.strip()
    if s in ("/", "/*", "/."):
        return "critical", None
    if s in ("~", "~/", "~/*"):
        return "critical", None
    if s.startswith("/"):
        m = _POSIX_WSL_MNT_RE.match(s)
        if m:
            drv = m.group(1).upper()
            rest = (m.group(2) or "").replace("/", "\\")
            return None, f"{drv}:\\{rest}" if rest else f"{drv}:\\"
        return "outside", None
    return None, None


def assess_delete_target(
    raw_target: str,
    base_cwd: str | None,
    base_unknown: bool,
    after_cd: bool,
    safe_roots: list[str],
    environ: dict[str, str],
    shell: str = "ps",
    quoted_single: bool = False,
    quoted: bool = False,
) -> TargetAssessment:
    """Classify a recursive delete target into critical / outside / safe_root / unresolved / safe_inside."""
    crit = build_critical_paths(environ, include_realpath=False)
    if not raw_target or not raw_target.strip():
        return TargetAssessment("unresolved")

    t = raw_target.strip()

    # Exact POSIX root or home shortcuts before expansion
    if t in ("/", "/*", "/."):
        return TargetAssessment("critical")
    if t in ("~", "~/", "~\\", "~/*", "~\\*"):
        return TargetAssessment("critical")

    # Unquoted PowerShell expressions: (Get-Foo), @(Get-Foo), { ... }, $(...), splatting
    if shell == "ps" and not quoted and not quoted_single:
        if t.startswith(("(", "@(", "{")):
            return TargetAssessment("unresolved")

    # Subexpressions, script blocks, splatting
    if "$(" in t or "`" in t:
        return TargetAssessment("unresolved")
    if t.startswith("@") and len(t) > 1 and (t[1].isalpha() or t[1] == "_"):
        return TargetAssessment("unresolved")

    # Normalize PowerShell FileSystem:: provider prefix
    t = strip_ps_provider_prefix(t)
    if not t:
        return TargetAssessment("unresolved")

    # Device paths -> unresolved
    if winpath.is_device_path(t):
        return TargetAssessment("unresolved")

    # POSIX absolute paths in POSIX shell
    if shell == "posix" and t.startswith("/"):
        override_kind, translated = _translate_posix_target(t)
        if override_kind:
            return TargetAssessment(override_kind)
        if translated:
            t = translated

    # Expand environment variables (unless single-quoted literal in PS/POSIX)
    if quoted_single and shell in ("ps", "posix"):
        expanded = t
    else:
        expanded = winpath.expand_vars(t, environ)
    expanded = strip_ps_provider_prefix(expanded)

    # Unexpanded variables remain -> unresolved
    if not (quoted_single and shell in ("ps", "posix")) and winpath.has_unexpanded_vars(expanded):
        return TargetAssessment("unresolved")

    # cmd FOR loop variables (%i, %%i, %~fi) or batch args (%1, %*) -> unresolved
    if shell == "cmd" and "%" in expanded and _CMD_LOOP_VAR_RE.search(expanded):
        return TargetAssessment("unresolved")

    # Drive-relative (C:foo) or device path after expansion -> unresolved
    if winpath.is_drive_relative(expanded) or winpath.is_device_path(expanded):
        return TargetAssessment("unresolved")

    # UNC network paths -> NEVER call realpath/exists/isdir; always outside safe roots
    if winpath.is_unc(expanded):
        return TargetAssessment("outside", winpath.normalize(expanded))

    # Root-relative Windows path like \Windows or \* (depends on current drive)
    if expanded.startswith("\\") or (shell != "posix" and expanded.startswith("/")):
        if expanded in ("\\", "\\*", "/", "/*"):
            return TargetAssessment("critical")
        if base_unknown or after_cd or not base_cwd:
            return TargetAssessment("unresolved")
        drv, _ = ntpath.splitdrive(base_cwd)
        if not drv:
            return TargetAssessment("unresolved")
        expanded = drv + expanded.replace("/", "\\")

    had_dotdot = bool(_DOTDOT_SEG_RE.search(expanded))
    static_raw, had_wildcard = _strip_wildcard_to_static_prefix(expanded)

    is_abs = bool(_ABS_DRIVE_RE.match(static_raw))
    if not is_abs:
        if base_unknown or after_cd or not base_cwd:
            return TargetAssessment("unresolved")
        if winpath.is_unc(base_cwd):
            return TargetAssessment("outside", winpath.normalize(ntpath.join(base_cwd, static_raw)))
        raw_joined = ntpath.join(base_cwd, static_raw)
    else:
        raw_joined = static_raw

    norm = winpath.normalize(raw_joined)

    # 1. Critical path check (pure string, zero I/O; critical always wins over safe roots)
    if is_critical_path(norm, crit):
        return TargetAssessment("critical", norm)

    # 2. Mapped network drive check BEFORE any filesystem I/O (zero lexists/realpath on remote drives)
    drive_cache: dict[str, int] = {}
    dtype = _cached_drive_type(norm, drive_cache)
    if dtype == DRIVE_REMOTE:
        return TargetAssessment("outside", norm)

    # 3. Pure-string safe root check BEFORE any filesystem access:
    #    Guarantees zero I/O on UNC, mapped/unknown drives, or any path outside safe roots.
    if not _is_within_any(norm, safe_roots):
        return TargetAssessment("outside", norm)

    # 3b. Refuse any filesystem probe unless drive is confirmed local fixed/removable (2 or 3)
    if dtype is not None and dtype not in _CONFIRMED_LOCAL_DRIVE_TYPES:
        return TargetAssessment("unresolved", norm)

    # 4. Safe root self or .git subtree check (logical path)
    if _is_safe_root_or_git(norm, safe_roots):
        return TargetAssessment("safe_root", norm)

    # 5. Path is logically inside a confirmed local safe root -> resolve nearest existing ancestor to catch junctions
    crit_real = build_critical_paths(environ, include_realpath=True, remote_cache=drive_cache)
    real_safe_roots = _resolve_real_safe_roots(safe_roots, crit_real, remote_cache=drive_cache)

    if had_dotdot:
        dd_hit = _check_unfolded_dotdot_escape(
            raw_joined, real_safe_roots, crit_real, remote_cache=drive_cache
        )
        if dd_hit is not None:
            return dd_hit

    real_norm = _realpath_nearest_ancestor(norm, drive_cache=drive_cache)
    if is_critical_path(real_norm, crit_real):
        return TargetAssessment("critical", real_norm)
    real_dtype = _cached_drive_type(real_norm, drive_cache)
    if real_dtype == DRIVE_REMOTE or (
        real_dtype is not None and real_dtype not in _CONFIRMED_LOCAL_DRIVE_TYPES
    ):
        return TargetAssessment("outside", real_norm)
    if not _is_within_any(real_norm, real_safe_roots):
        return TargetAssessment("outside", real_norm)
    if _is_safe_root_or_git(real_norm, real_safe_roots):
        return TargetAssessment("safe_root", real_norm)

    # 6. Wildcard combined with '..' inside safe root -> conservative unresolved
    if had_wildcard and had_dotdot:
        return TargetAssessment("unresolved", real_norm)

    return TargetAssessment("safe_inside", real_norm)
