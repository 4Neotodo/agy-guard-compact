"""Subprocess contract, fail-open, hot-path import whitelist, and cold-start tests."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import unittest

from tests._helpers import IsolatedTestCase, REPO_ROOT, run_hook

_PRE_TOOL_SCRIPT = os.path.join(REPO_ROOT, "hooks", "pre_tool.py")
_REASON_RE = re.compile(r"^\[agy-guard-compact\] [DA]-[A-Z]+ cmd#\d+: .+$")
_FORBIDDEN_OUTPUT_TOKENS = (
    '"allow"',
    '"overwrite"',
    '"permissionOverrides"',
    '"injectSteps"',
)
_FORBIDDEN_HOT_MODULES = (
    "pathlib",
    "urllib",
    "logging",
    "sqlite3",
    "subprocess",
    "shlex",
    "agc.common.log",
)


class TestGuardContract(IsolatedTestCase):
    def test_passthrough_failopen_zero_bytes_from_unrelated_cwd(self) -> None:
        unrelated_cwd = self.temp_dir
        passthrough_inputs: list[str | bytes | dict] = [
            "",
            "   \n\t  ",
            "{not valid json",
            "[]",
            '"just a string"',
            "12345",
            "null",
            b"x" * (8 * 1024 * 1024 + 64),  # > 8 MiB oversized stdin
            {
                "toolName": "unknown_tool",
                "toolInput": {"CommandLine": "Remove-Item -Recurse C:\\Windows"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "git status"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "Remove-Item -Recurse .\\dist"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
        ]
        for payload in passthrough_inputs:
            proc = run_hook(_PRE_TOOL_SCRIPT, payload, cwd=unrelated_cwd, env=self.test_env)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "", f"Expected 0 bytes stdout for {type(payload).__name__}")
            self.assertEqual(proc.stderr, "")
            self.assertNotEqual(proc.stdout.strip(), "{}")

        # AGC_DISABLE_GUARD=1 -> 0 bytes even on critical delete
        disabled_env = self.make_env(AGC_DISABLE_GUARD="1")
        proc_dis = run_hook(
            _PRE_TOOL_SCRIPT,
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "Remove-Item -Recurse C:\\Windows"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
            cwd=unrelated_cwd,
            env=disabled_env,
        )
        self.assertEqual(proc_dis.returncode, 0)
        self.assertEqual(proc_dis.stdout, "")
        self.assertEqual(proc_dis.stderr, "")

    def test_hit_output_contract_and_no_command_echo(self) -> None:
        unrelated_cwd = self.temp_dir
        sentinel = "SENTINEL_SECRET_TOKEN_XYZ_98765"
        outside_sentinel = os.path.join(self.test_root, sentinel)

        cases = [
            (
                f"Remove-Item -Recurse '{outside_sentinel}'",
                "deny",
                "D-OUT",
            ),
            (
                f"cat {sentinel}.pem",
                "deny",
                "D-SECRET",
            ),
            (
                f"git push -f origin {sentinel}",
                "force_ask",
                "A-PUSHF",
            ),
        ]

        for cmd, expected_decision, expected_rule in cases:
            proc = run_hook(
                _PRE_TOOL_SCRIPT,
                {
                    "toolName": "run_command",
                    "toolInput": {"CommandLine": cmd},
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                },
                cwd=unrelated_cwd,
                env=self.test_env,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stderr, "")
            lines = proc.stdout.splitlines()
            self.assertEqual(len(lines), 1, f"Expected single JSON line, got: {proc.stdout!r}")
            raw_line = lines[0]
            for forbidden in _FORBIDDEN_OUTPUT_TOKENS:
                self.assertNotIn(forbidden, raw_line)
            self.assertNotEqual(raw_line.strip(), "{}")
            self.assertNotIn(sentinel, raw_line)

            obj = json.loads(raw_line)
            self.assertEqual(set(obj.keys()), {"decision", "reason"})
            self.assertEqual(obj["decision"], expected_decision)
            self.assertLessEqual(len(obj["reason"]), 160)
            self.assertRegex(obj["reason"], _REASON_RE)
            self.assertIn(f"{expected_rule} cmd#1:", obj["reason"])

    def test_debug_payload_log_whitelisted_no_values_and_silent_error(self) -> None:
        log_file = os.path.join(self.temp_dir, "debug_payload.jsonl")
        sentinel_val = "ULTRA_SECRET_VALUE_DO_NOT_LOG"
        env_log = self.make_env(AGC_DEBUG_PAYLOAD_LOG=log_file)

        proc = run_hook(
            _PRE_TOOL_SCRIPT,
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": f"echo {sentinel_val}", "Cwd": self.workspace_dir},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
            cwd=self.temp_dir,
            env=env_log,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(proc.stderr, "")

        with open(log_file, encoding="utf-8") as fh:
            content = fh.read()
        self.assertNotIn(sentinel_val, content)
        self.assertNotIn(self.workspace_dir, content)
        rec = json.loads(content.strip())
        self.assertEqual(rec["tool"], "run_command")
        self.assertEqual(rec["argKeys"].get("CommandLine"), "str")

        # Unwritable directory path as log file -> silent ignore (fail-open)
        env_bad_log = self.make_env(AGC_DEBUG_PAYLOAD_LOG=self.temp_dir)
        proc2 = run_hook(
            _PRE_TOOL_SCRIPT,
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "git status"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
            cwd=self.temp_dir,
            env=env_bad_log,
        )
        self.assertEqual(proc2.returncode, 0)
        self.assertEqual(proc2.stdout, "")
        self.assertEqual(proc2.stderr, "")

    def test_hot_path_import_whitelist(self) -> None:
        probe = "\n".join(
            [
                "import json, os, sys",
                f"sys.path.insert(0, {REPO_ROOT!r})",
                "from agc.guard import engine",
                "env = dict(os.environ)",
                f"ws = {self.workspace_dir!r}",
                "cmds = ('git status', 'Remove-Item -Recurse C:\\\\Windows', 'cat .env', 'pwsh -enc ZQBjAGgAbwAgADEA')",
                "for cmd in cmds:",
                "    engine.main(json.dumps({'toolName':'run_command','toolInput':{'CommandLine':cmd},'cwd':ws,'workspacePaths':[ws]}), env)",
                "print(json.dumps(sorted(sys.modules.keys())))",
            ]
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-c", probe],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.temp_dir,
            env=self.test_env,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        loaded = set(json.loads(proc.stdout.decode("utf-8")))
        for forbidden in _FORBIDDEN_HOT_MODULES:
            self.assertNotIn(forbidden, loaded, f"Forbidden module imported on hot path: {forbidden}")
            sub_hits = [m for m in loaded if m.startswith(forbidden + ".")]
            self.assertEqual(sub_hits, [], f"Forbidden submodules imported on hot path: {sub_hits}")

    def test_cold_start_30_samples_p50_p95(self) -> None:
        payload_bytes = json.dumps(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "git status"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        ).encode("utf-8")

        samples_ms: list[float] = []
        for _ in range(30):
            t0 = time.perf_counter()
            proc = subprocess.run(
                [sys.executable, "-I", "-B", _PRE_TOOL_SCRIPT],
                input=payload_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.temp_dir,
                env=self.test_env,
                timeout=10.0,
                check=False,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertEqual(proc.stderr, b"")
            samples_ms.append(elapsed_ms)

        samples_ms.sort()
        p50 = samples_ms[len(samples_ms) // 2]
        p95 = samples_ms[int(len(samples_ms) * 0.95)]
        # CI budget <= 400 ms (local target <= 150 ms)
        self.assertLessEqual(
            p95,
            400.0,
            f"Cold start p95 exceeded CI budget: p50={p50:.1f}ms, p95={p95:.1f}ms",
        )

        # Also verify cmd /s /c invocation matching hooks.json host execution shape
        cmd_line = f'cmd /s /c ""{sys.executable}" -I -B hooks\\pre_tool.py"'
        proc_cmd = subprocess.run(
            cmd_line,
            input=payload_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=REPO_ROOT,
            env=self.test_env,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc_cmd.returncode, 0, proc_cmd.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc_cmd.stdout, b"")
        self.assertEqual(proc_cmd.stderr, b"")


if __name__ == "__main__":
    unittest.main()
