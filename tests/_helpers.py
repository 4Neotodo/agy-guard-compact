"""Shared test isolation base class and hook runner helpers."""

from __future__ import annotations

import json
import ntpath
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from agc.common import env as agc_env  # noqa: E402
from agc.common import log as agc_log  # noqa: E402


def _capture_host_real_roots() -> tuple[str, str]:
    home = os.environ.get("AGC_TEST_REAL_HOME") or os.path.expanduser("~")
    localappdata = os.environ.get("AGC_TEST_REAL_LOCALAPPDATA") or os.environ.get("LOCALAPPDATA")
    if not localappdata:
        localappdata = ntpath.join(home, "AppData", "Local")
    return os.path.abspath(home), os.path.abspath(localappdata)


_ORIG_REAL_HOME, _ORIG_REAL_LOCALAPPDATA = _capture_host_real_roots()


def _strip_real_agy_from_path(raw_path: str) -> str:
    """Remove any PATH directory that contains agy.exe/agy.cmd/agy.bat/agy."""
    if not raw_path:
        return ""
    kept: list[str] = []
    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned:
            continue
        has_agy = False
        for name in ("agy.exe", "agy.cmd", "agy.bat", "agy"):
            if os.path.isfile(os.path.join(cleaned, name)):
                has_agy = True
                break
        if not has_agy:
            kept.append(entry)
    return os.pathsep.join(kept)


def _rmtree_retry(path: str, attempts: int = 8, delay: float = 0.1) -> None:
    if not path or not os.path.exists(path):
        return
    for i in range(attempts):
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if i == attempts - 1:
                shutil.rmtree(path, ignore_errors=True)
                return
            time.sleep(delay)


def run_hook(
    script: str,
    payload: str | dict | bytes,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> subprocess.CompletedProcess[str]:
    """Run a hook script in an isolated Python (-I -B) subprocess from an unrelated cwd."""
    abs_script = script if os.path.isabs(script) else os.path.join(REPO_ROOT, script)
    if isinstance(payload, bytes):
        stdin_bytes = payload
    elif isinstance(payload, str):
        stdin_bytes = payload.encode("utf-8")
    else:
        stdin_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    run_env = dict(os.environ) if env is None else dict(env)
    run_cwd = cwd or run_env.get("TEMP") or tempfile.gettempdir()

    proc = subprocess.run(
        [sys.executable, "-I", "-B", abs_script],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=run_cwd,
        env=run_env,
        timeout=timeout,
        check=False,
    )
    return subprocess.CompletedProcess(
        args=proc.args,
        returncode=proc.returncode,
        stdout=proc.stdout.decode("utf-8", "replace"),
        stderr=proc.stderr.decode("utf-8", "replace"),
    )


class IsolatedTestCase(unittest.TestCase):
    """Base test case enforcing AGC_TEST_MODE=1 and strict real-root isolation."""

    real_home: str = _ORIG_REAL_HOME
    real_localappdata: str = _ORIG_REAL_LOCALAPPDATA
    _class_tmp: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.real_home = _ORIG_REAL_HOME
        cls.real_localappdata = _ORIG_REAL_LOCALAPPDATA
        agc_env.register_real_roots(cls.real_home, cls.real_localappdata)
        cls._class_tmp = tempfile.mkdtemp(prefix="agc-test-")

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            agc_log.close_loggers()
        finally:
            _rmtree_retry(cls._class_tmp)
            cls._class_tmp = ""
            super().tearDownClass()

    def setUp(self) -> None:
        super().setUp()
        self._prev_env = dict(os.environ)
        self.test_root = tempfile.mkdtemp(prefix="case-", dir=self._class_tmp)
        self.fake_home = os.path.join(self.test_root, "home")
        self.gemini_dir = os.path.join(self.fake_home, ".gemini")
        self.localappdata = os.path.join(self.fake_home, "AppData", "Local")
        self.appdata = os.path.join(self.fake_home, "AppData", "Roaming")
        self.state_dir = os.path.join(self.localappdata, "agy-guard-compact")
        self.temp_dir = os.path.join(self.test_root, "tmp")
        self.workspace_dir = os.path.join(self.test_root, "workspace")
        self.stubs_dir = os.path.join(self.test_root, "stubs")

        for d in (
            self.fake_home,
            self.gemini_dir,
            self.localappdata,
            self.appdata,
            self.state_dir,
            self.temp_dir,
            self.workspace_dir,
            self.stubs_dir,
        ):
            os.makedirs(d, exist_ok=True)

        clean_env: dict[str, str] = {}
        for k, v in self._prev_env.items():
            ku = k.upper()
            if ku.startswith("AGC_") or ku.startswith("AGY_"):
                continue
            clean_env[k] = v

        # Filter PATH to remove any directory containing real agy.exe
        path_key = next((k for k in clean_env if k.upper() == "PATH"), "PATH")
        clean_env[path_key] = _strip_real_agy_from_path(clean_env.get(path_key, ""))

        clean_env.update(
            {
                "AGC_TEST_MODE": "1",
                "AGC_TEST_REAL_HOME": self.real_home,
                "AGC_TEST_REAL_LOCALAPPDATA": self.real_localappdata,
                "AGC_GEMINI_DIR": self.gemini_dir,
                "AGC_STATE_DIR": self.state_dir,
                "USERPROFILE": self.fake_home,
                "HOME": self.fake_home,
                "LOCALAPPDATA": self.localappdata,
                "APPDATA": self.appdata,
                "TEMP": self.temp_dir,
                "TMP": self.temp_dir,
            }
        )
        self.test_env = clean_env

        os.environ.clear()
        os.environ.update(self.test_env)
        agc_log.close_loggers()

    def tearDown(self) -> None:
        try:
            agc_log.close_loggers()
        finally:
            os.environ.clear()
            os.environ.update(self._prev_env)
            super().tearDown()

    def make_env(self, **overrides: str | None) -> dict[str, str]:
        """Return a copy of the isolated test environment with optional overrides."""
        env = dict(self.test_env)
        for k, v in overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
        return env

    def write_agy_stub(self, python_code: str, name: str = "fake_agy") -> str:
        """Create a Python-backed .cmd stub for agy and bind AGC_AGY_BIN to it."""
        py_path = os.path.join(self.stubs_dir, f"{name}.py")
        cmd_path = os.path.join(self.stubs_dir, f"{name}.cmd")
        with open(py_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(python_code)
        with open(cmd_path, "w", encoding="ascii", newline="\r\n") as f:
            f.write(f'@echo off\n"{sys.executable}" -I -B "{py_path}" %*\n')
        self.test_env["AGC_AGY_BIN"] = cmd_path
        os.environ["AGC_AGY_BIN"] = cmd_path
        return cmd_path
