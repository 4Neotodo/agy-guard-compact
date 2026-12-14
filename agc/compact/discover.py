"""Discovery of Antigravity storage directories, agy binary, and versions."""

from __future__ import annotations

from dataclasses import dataclass
import json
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

    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    found = _find_in_path(env.get(path_key, ""))
    if found:
        return agc_env.assert_not_real_root(found, env)

    la = env.get("LOCALAPPDATA")
    if not la:
        home = env.get("USERPROFILE") or env.get("HOME") or os.path.expanduser("~")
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


def get_desktop_ls_version(environ: dict[str, str] | None = None) -> str | None:
    """Return desktop Antigravity LS version via AGC_LS_VERSION or read-only metadata."""
    env = os.environ if environ is None else environ
    override = agc_env.str_env("AGC_LS_VERSION", "", env)
    if override:
        return override

    la = env.get("LOCALAPPDATA")
    if not la:
        return None
    base = winpath.normalize(ntpath.abspath(la))
    if agc_env.is_test_mode(env):
        agc_env.assert_not_real_root(base, env)

    candidates = (
        ntpath.join(base, "Programs", "Antigravity", "resources", "app", "package.json"),
        ntpath.join(base, "Programs", "Antigravity", "resources", "app", "product.json"),
        ntpath.join(base, "Antigravity", "resources", "app", "package.json"),
    )
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
            if isinstance(data, dict):
                ver = data.get("version") or data.get("lsVersion")
                if isinstance(ver, str) and ver.strip():
                    return ver.strip()
        except (OSError, ValueError):
            continue
    return None
