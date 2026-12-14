"""Discovery of Antigravity storage directories, agy binary, and versions."""

from __future__ import annotations

from collections.abc import Mapping
import ctypes
from dataclasses import dataclass
import ntpath
import os
import subprocess

from agc.common import env as agc_env
from agc.common import winpath

STANDARD_APP_DIRS: tuple[str, ...] = (
    "antigravity",
    "antigravity-cli",
    "antigravity-ide",
)

CREATE_NO_WINDOW = 0x08000000


@dataclass(frozen=True)
class StoreInfo:
    """Metadata for a discovered Antigravity conversation store."""

    store_root: str
    app_dir: str
    db_path: str
    channel: str  # "acp" or "none"


def discover_stores(environ: dict[str, str] | None = None) -> list[StoreInfo]:
    """Discover standard Antigravity stores under <gemini_dir>."""
    gdir = agc_env.gemini_dir(environ)
    stores: list[StoreInfo] = []
    for app_dir in STANDARD_APP_DIRS:
        store_root = winpath.normalize(ntpath.join(gdir, app_dir))
        db_path = winpath.normalize(ntpath.join(store_root, "conversation_summaries.db"))
        if os.path.isfile(db_path):
            stores.append(
                StoreInfo(
                    store_root=store_root,
                    app_dir=app_dir,
                    db_path=db_path,
                    channel="acp",
                )
            )
    return stores


def classify_transcript_store(
    transcript_path: str,
    environ: dict[str, str] | None = None,
) -> tuple[str | None, str, str]:
    """Classify a transcriptPath into (store_root, app_dir, channel).

    Standard transcripts live under <gemini_dir>\\<appDir>\\brain\\... and map to
    channel "acp" when <appDir> is a standard Antigravity app data directory.
    Custom storage roots (such as Orca agy-sessions\\<hash>) map to channel "none".
    """
    if not transcript_path or not isinstance(transcript_path, str):
        return None, "", "none"

    gdir = agc_env.gemini_dir(environ)
    norm_tx = winpath.normalize(ntpath.abspath(transcript_path))

    if winpath.is_within(norm_tx, gdir):
        gc = winpath.components(gdir)
        tc = winpath.components(norm_tx)
        rel = tc[len(gc) :]
        if len(rel) >= 3 and rel[1] == "brain":
            app_dir_lower = rel[0]
            for std in STANDARD_APP_DIRS:
                if app_dir_lower == std.lower():
                    store_root = winpath.normalize(ntpath.join(gdir, std))
                    return store_root, std, "acp"
            return None, "", "none"

    # Custom storage path outside <gemini_dir>\<appDir>\brain\...
    parts = norm_tx.split("\\")
    for idx, part in enumerate(parts):
        if part.lower() == "brain" and idx >= 1:
            custom_root = "\\".join(parts[:idx])
            if len(custom_root) == 2 and custom_root[1] == ":":
                custom_root += "\\"
            return winpath.normalize(custom_root), "", "none"

    return None, "", "none"


def _env_get_ci(env: Mapping[str, str], name: str) -> str:
    """Case-insensitive environment variable lookup (handles dict(os.environ) uppercase keys on Windows)."""
    direct = env.get(name)
    if direct is not None:
        return direct
    target = name.upper()
    for k, v in env.items():
        if k.upper() == target:
            return v
    return ""


def _find_in_path(path_value: str) -> str | None:
    if not path_value:
        return None
    for entry in path_value.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned:
            continue
        for name in ("agy.exe", "agy.cmd", "agy.bat"):
            cand = ntpath.join(cleaned, name)
            if os.path.isfile(cand):
                return winpath.normalize(ntpath.abspath(cand))
    return None


def discover_agy_bin(environ: dict[str, str] | None = None) -> str | None:
    """Resolve agy executable path in order: AGC_AGY_BIN -> PATH -> %LOCALAPPDATA%\\agy\\bin\\agy.exe.

    In AGC_TEST_MODE=1, AGC_AGY_BIN must be explicitly provided; otherwise raises RuntimeError
    to prevent falling back to host PATH or host %LOCALAPPDATA%.
    """
    env = os.environ if environ is None else environ
    configured = agc_env.str_env("AGC_AGY_BIN", "", env)
    if configured:
        norm = winpath.normalize(ntpath.abspath(configured))
        agc_env.assert_not_real_root(norm, env)
        return norm if os.path.isfile(norm) else None

    if agc_env.is_test_mode(env):
        raise RuntimeError(
            "AGC_TEST_MODE requires AGC_AGY_BIN to be set; refusing to discover host agy binary"
        )

    found = _find_in_path(_env_get_ci(env, "PATH"))
    if found:
        return agc_env.assert_not_real_root(found, env)

    la = _env_get_ci(env, "LOCALAPPDATA")
    if not la:
        home = _env_get_ci(env, "USERPROFILE") or _env_get_ci(env, "HOME") or os.path.expanduser("~")
        la = ntpath.join(home, "AppData", "Local")
    default_bin = winpath.normalize(ntpath.join(ntpath.abspath(la), "agy", "bin", "agy.exe"))
    agc_env.assert_not_real_root(default_bin, env)
    if os.path.isfile(default_bin):
        return default_bin
    return None


def get_agy_version(
    agy_bin: str,
    environ: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> str | None:
    """Invoke `<agy_bin> --version` safely and return the stripped version string."""
    if not agy_bin:
        return None
    env = os.environ if environ is None else environ
    agc_env.assert_not_real_root(agy_bin, env)
    if not os.path.isfile(agy_bin):
        return None
    try:
        proc = subprocess.run(
            [agy_bin, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env),
            timeout=timeout,
            check=False,
            creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    text = proc.stdout.decode("utf-8", "replace").strip()
    if not text:
        text = proc.stderr.decode("utf-8", "replace").strip()
    if not text:
        return None
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s
    return None


class _VS_FIXEDFILEINFO(ctypes.Structure):
    _fields_ = [
        ("dwSignature", ctypes.c_uint32),
        ("dwStrucVersion", ctypes.c_uint32),
        ("dwFileVersionMS", ctypes.c_uint32),
        ("dwFileVersionLS", ctypes.c_uint32),
        ("dwProductVersionMS", ctypes.c_uint32),
        ("dwProductVersionLS", ctypes.c_uint32),
        ("dwFileFlagsMask", ctypes.c_uint32),
        ("dwFileFlags", ctypes.c_uint32),
        ("dwFileOS", ctypes.c_uint32),
        ("dwFileType", ctypes.c_uint32),
        ("dwFileSubtype", ctypes.c_uint32),
        ("dwFileDateMS", ctypes.c_uint32),
        ("dwFileDateLS", ctypes.c_uint32),
    ]


_VS_FFI_SIGNATURE = 0xFEEF04BD


def read_pe_file_version(exe_path: str) -> str | None:
    """Read PE FileVersion/ProductVersion purely read-only via Windows version.dll (never executes binary)."""
    if os.name != "nt" or not exe_path or not os.path.isfile(exe_path):
        return None
    try:
        version_dll = ctypes.WinDLL("version.dll")
        get_size = version_dll.GetFileVersionInfoSizeW
        get_size.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        get_size.restype = ctypes.c_uint32

        get_info = version_dll.GetFileVersionInfoW
        get_info.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        get_info.restype = ctypes.c_int

        query_val = version_dll.VerQueryValueW
        query_val.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        query_val.restype = ctypes.c_int

        dummy = ctypes.c_uint32(0)
        size = int(get_size(exe_path, ctypes.byref(dummy)))
        if size <= 0:
            return None

        buf = ctypes.create_string_buffer(size)
        if not get_info(exe_path, 0, size, buf):
            return None

        lp_buf = ctypes.c_void_p()
        pu_len = ctypes.c_uint32(0)
        if not query_val(buf, "\\", ctypes.byref(lp_buf), ctypes.byref(pu_len)):
            return None
        if not lp_buf.value or pu_len.value < ctypes.sizeof(_VS_FIXEDFILEINFO):
            return None

        info = ctypes.cast(lp_buf, ctypes.POINTER(_VS_FIXEDFILEINFO)).contents
        if info.dwSignature != _VS_FFI_SIGNATURE:
            return None

        ms, ls = info.dwFileVersionMS, info.dwFileVersionLS
        if ms == 0 and ls == 0:
            ms, ls = info.dwProductVersionMS, info.dwProductVersionLS
        if ms == 0 and ls == 0:
            return None

        major = (ms >> 16) & 0xFFFF
        minor = ms & 0xFFFF
        build = (ls >> 16) & 0xFFFF
        rev = ls & 0xFFFF
        return f"{major}.{minor}.{build}.{rev}"
    except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
        return None


def get_desktop_ls_version(environ: dict[str, str] | None = None) -> str | None:
    """Return desktop Antigravity version via read-only PE version info.

    AGC_LS_VERSION override is honored ONLY when AGC_TEST_MODE=1. Outside test mode,
    AGC_LS_VERSION is completely ignored and standard installation paths are inspected
    read-only via version.dll (never executing language_server.exe).
    """
    env = os.environ if environ is None else environ
    test_mode = agc_env.is_test_mode(env)

    if test_mode:
        override = agc_env.str_env("AGC_LS_VERSION", "", env)
        if override:
            return override

    candidates: list[str] = []
    la = _env_get_ci(env, "LOCALAPPDATA")
    if la and la.strip():
        la_base = winpath.normalize(ntpath.abspath(la.strip()))
        if test_mode:
            agc_env.assert_not_real_root(la_base, env)
        candidates.extend(
            [
                ntpath.join(la_base, "Programs", "Antigravity", "Antigravity.exe"),
                ntpath.join(la_base, "Programs", "Antigravity", "resources", "bin", "language_server.exe"),
                ntpath.join(la_base, "Antigravity", "Antigravity.exe"),
                ntpath.join(la_base, "Antigravity", "resources", "bin", "language_server.exe"),
            ]
        )

    # In test mode, never probe host ProgramFiles installation directories.
    if not test_mode:
        for pf_key in ("ProgramFiles", "ProgramFiles(x86)"):
            pf_raw = _env_get_ci(env, pf_key)
            if pf_raw and pf_raw.strip():
                pf_base = winpath.normalize(ntpath.abspath(pf_raw.strip()))
                candidates.extend(
                    [
                        ntpath.join(pf_base, "Antigravity", "Antigravity.exe"),
                        ntpath.join(pf_base, "Antigravity", "resources", "bin", "language_server.exe"),
                    ]
                )

    for exe_path in candidates:
        ver = read_pe_file_version(exe_path)
        if ver:
            return ver
    return None
