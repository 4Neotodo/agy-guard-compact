"""Subprocess contract, fail-open, hot-path import whitelist, and cold-start tests."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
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
        # 1. Minimal-import verification on safe `git status` passthrough path via real hooks/pre_tool.py
        #    (probe itself imports ONLY os and sys — never json/re/enum/functools/collections).
        payload_bytes = json.dumps(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "git status"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        ).encode("utf-8")
        mods_out = os.path.join(self.temp_dir, "hot_path_mods.txt")
        probe_git_status = "\n".join(
            [
                "import os, sys",
                f"_script = {_PRE_TOOL_SCRIPT!r}",
                f"_out = {mods_out!r}",
                "sys.argv = [_script]",
                "with open(_script, 'rb') as _fh:",
                "    _src = _fh.read()",
                "_rc = 0",
                "try:",
                "    exec(compile(_src, _script, 'exec'), {'__name__': '__main__', '__file__': _script})",
                "except SystemExit as _exc:",
                "    _rc = _exc.code if isinstance(_exc.code, int) else 0",
                "with open(_out, 'w', encoding='utf-8') as _mf:",
                "    _mf.write('\\n'.join(sorted(sys.modules.keys())))",
                "raise SystemExit(_rc)",
            ]
        )
        proc_git = subprocess.run(
            [sys.executable, "-I", "-B", "-c", probe_git_status],
            input=payload_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.temp_dir,
            env=self.test_env,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc_git.returncode, 0, proc_git.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc_git.stdout, b"")
        self.assertEqual(proc_git.stderr, b"")
        with open(mods_out, "r", encoding="utf-8") as fh:
            loaded_git = {line.strip() for line in fh if line.strip()}
        git_disallowed = (
            *_FORBIDDEN_HOT_MODULES,
            "json",
            "re",
            "enum",
            "functools",
            "collections",
            "ctypes",
            "base64",
            "agc.common.failopen",
            "agc.guard.paths",
            "agc.guard.lexer",
            "agc.guard.extract",
            "agc.guard.rules_delete",
            "agc.guard.rules_secret",
            "agc.guard.rules_vcs_sql",
            "agc.guard.tripwire",
        )
        for mod in git_disallowed:
            self.assertNotIn(mod, loaded_git, f"Unnecessary module imported on git status hot path: {mod}")
            sub_hits = [m for m in loaded_git if m.startswith(mod + ".")]
            self.assertEqual(sub_hits, [], f"Unnecessary submodules imported on git status hot path: {sub_hits}")
        agc_loaded = sorted(m for m in loaded_git if m == "agc" or m.startswith("agc."))
        self.assertEqual(agc_loaded, ["agc", "agc.guard", "agc.guard.engine"])

        # 2. Full rule-trigger sweep: forbidden heavy modules must NEVER be imported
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

    def test_cold_start_smoke_passthrough_and_import_whitelist(self) -> None:
        """Lightweight smoke test for both hook launch paths (G9 benchmark enforces 400ms p95 budget)."""
        payload_bytes = json.dumps(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "git status"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        ).encode("utf-8")

        # Path 1: Direct `python -I -B hooks\pre_tool.py`
        proc_direct = subprocess.run(
            [sys.executable, "-I", "-B", _PRE_TOOL_SCRIPT],
            input=payload_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.temp_dir,
            env=self.test_env,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc_direct.returncode, 0, proc_direct.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc_direct.stdout, b"")
        self.assertEqual(proc_direct.stderr, b"")

        # Path 2: `cmd /s /c ""python" -I -B hooks\pre_tool.py"` matching hooks.json host execution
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

        # Fast JSON parser equivalence & os.environ non-mutation checks
        from agc.guard import engine

        complex_payload = {
            "toolName": "run_command",
            "toolInput": {
                "CommandLine": "git status",
                "nested": [1, -2.5, 1e3, True, False, None, {"k": "v\\n\u4e2d"}],
            },
            "cwd": self.workspace_dir,
            "workspacePaths": [self.workspace_dir],
        }
        parsed_fast = engine._fast_parse_json_object(json.dumps(complex_payload))
        self.assertEqual(parsed_fast, complex_payload)
        dup_json = '{"a": 1, "a": 2}'
        self.assertEqual(engine._fast_parse_json_object(dup_json), {"a": 2})
        for fallback_input in ("", "[]", "null", "{bad", '{"a": 01}', '{"a": 1} trailing'):
            self.assertIs(engine._fast_parse_json_object(fallback_input), engine._PARSE_FALLBACK)

        env_before = dict(self.test_env)
        self.assertIsNone(engine.main(payload_bytes.decode("utf-8"), self.test_env))
        self.assertEqual(self.test_env, env_before)

    def test_tripwire_a_trip_fallback_priority_and_zero_false_positives(self) -> None:
        from agc.guard import engine

        def _eval(cmd: str) -> dict | None:
            raw = engine.main(
                json.dumps(
                    {
                        "toolName": "run_command",
                        "toolInput": {"CommandLine": cmd},
                        "cwd": self.workspace_dir,
                        "workspacePaths": [self.workspace_dir],
                    }
                ),
                self.test_env,
            )
            return json.loads(raw) if raw is not None else None

        # Unknown wrapper triggers force_ask/A-TRIP across all 5 categories + Unicode/comment obfuscation
        trip_cmds = (
            "xrun gc .env",
            "xrun gc \u201c.env\u201d",
            "xrun gc\u00A0.env",
            "xrun <# comment #> cat id_rsa",
            r"xrun ri -r C:\Outside",
            "xrun ri \u2013Recurse C:\\Outside",
            r"Remove-Item -Recurse .\dist; xrun ri -r C:\Outside",
            "xrun git push --force origin feat",
            "xrun git push origin +HEAD:feat",
            "xrun git reset --hard",
            "xrun git clean -xdf",
            'xrun psql -c "DROP TABLE users"',
            'xrun mysql -e "TRUNCATE TABLE logs"',
        )
        for cmd in trip_cmds:
            res = _eval(cmd)
            self.assertIsNotNone(res, f"Expected A-TRIP for {cmd!r}")
            self.assertEqual(res["decision"], "force_ask", f"A-TRIP must never deny: {cmd!r} -> {res!r}")
            self.assertRegex(res["reason"], _REASON_RE)
            self.assertIn("A-TRIP cmd#1:", res["reason"])
            self.assertLessEqual(len(res["reason"]), 160)

        # Exact rules always win over A-TRIP
        for cmd, dec, rid in (
            ("gc .env", "deny", "D-SECRET"),
            ("xrun (gc .env)", "deny", "D-SECRET"),
            (r"xrun (ri -r -fo C:\Outside)", "deny", "D-OUT"),
            ("foreach ($i in 1) { git reset --hard }", "force_ask", "A-GITD"),
        ):
            res = _eval(cmd)
            self.assertIsNotNone(res, cmd)
            self.assertEqual(res["decision"], dec, f"{cmd}: {res!r}")
            self.assertIn(f"{rid} cmd#1:", res["reason"], f"{cmd}: {res!r}")

        # Zero false positives on safe everyday commands, verified safe-root deletes, and standalone pure prints
        for safe_cmd in (
            "git status",
            "git log",
            "git push origin feat",
            'git commit -m "chore: update docs and tests"',
            'rg "def main" src\\',
            "cat .env.example",
            "gc .env.example",
            r"Remove-Item -Recurse -Force .\dist\*",
            r"rm -rf .\dist",
            r"ri -r -fo .\build",
            "echo 'text'",
            """echo '[IO.File]::ReadAllText(".env")'""",
            'psql -c "SELECT 1"',
            'echo "SELECT 1" | xrun psql',
            "xrun # gc .env",
            r'node mcp-server.mjs --cli check "Remove-Item -Recurse .\dist"',
            r'node mcp-server.mjs --cli check "if exist .\dist rd /s /q .\dist"',
        ):
            self.assertIsNone(_eval(safe_cmd), f"False positive on {safe_cmd!r}")

        # R6 Rule 2: unconditional 4-category danger pairs NEVER suppressed by verified_*_safe
        for uncond_trip in (
            "git push origin -- --force",
            'git commit -m "fix cat .env and rm -rf handling"',
            'rg "rm -rf" src\\',
            "grep -F .env README.md",
            'psql -c "SELECT \'DROP TABLE users\'"',
        ):
            res_u = _eval(uncond_trip)
            self.assertIsNotNone(res_u, f"Expected unconditional A-TRIP for {uncond_trip!r}")
            self.assertEqual(res_u["decision"], "force_ask", f"{uncond_trip}: {res_u!r}")
            self.assertIn("A-TRIP cmd#1:", res_u["reason"], f"{uncond_trip}: {res_u!r}")

        # R2-D3 & R4F: unverified wrapped/piped SQL mentioning DROP/TRUNCATE hits A-TRIP (never masked)
        for pipe_hit in (
            'echo "DROP TABLE users" | xrun psql',
            "echo 'DROP TABLE users' | xrun psql",
            'xrun psql -c "SELECT \'DROP TABLE users\'"',
            """echo "SELECT 'DROP TABLE users'" | xrun psql""",
            r'''xrun mysql -e "SELECT 'a\''; DROP TABLE users -- '"''',
        ):
            res_p = _eval(pipe_hit)
            self.assertIsNotNone(res_p, pipe_hit)
            self.assertEqual(res_p["decision"], "force_ask", f"{pipe_hit}: {res_p!r}")
            self.assertIn("A-TRIP cmd#1:", res_p["reason"], f"{pipe_hit}: {res_p!r}")

        # R2-D1: agy-fast dual-shell tripwire must NOT suppress PS hits via cmd swallowing ';' or '$('
        def _eval_mcp(cmd: str) -> dict | None:
            raw = engine.main(
                json.dumps(
                    {
                        "toolName": "call_mcp_tool",
                        "toolInput": {
                            "ServerName": "agy-fast",
                            "ToolName": "run_checks",
                            "Arguments": {"commands": [cmd]},
                        },
                        "cwd": self.workspace_dir,
                        "workspacePaths": [self.workspace_dir],
                    }
                ),
                self.test_env,
            )
            return json.loads(raw) if raw is not None else None

        for dual_hit in (
            "echo ok; xrun gc .env",
            "git status; xrun git reset --hard",
            r"cat README.md; xrun rm -rf C:\Outside",
            "echo $(xrun gc .env)",
            "echo (xrun gc .env)",
            "echo 'a & xrun gc .env'",
            "echo 'a & xrun gc .env; ok'",
            "echo 'a & xrun gc .env '; echo b",
            r"echo 'a & xrun gc .env '; Remove-Item -Recurse -Force .\dist\*",
            "echo \u2018a & xrun gc .env \u2019; echo b",
            r"echo 'a & rm -rf C:\Outside'; echo b",
            r"Remove-Item -Recurse .\dist; xrun ri -r C:\Outside",
        ):
            res_d = _eval_mcp(dual_hit)
            self.assertIsNotNone(res_d, f"Expected A-TRIP on agy-fast for {dual_hit!r}")
            self.assertEqual(res_d["decision"], "force_ask", f"{dual_hit}: {res_d!r}")
            self.assertIn("A-TRIP cmd#1:", res_d["reason"], f"{dual_hit}: {res_d!r}")

        for dual_safe in (
            r"Remove-Item -Recurse -Force .\dist\*",
            r"echo 'a'; Remove-Item -Recurse -Force .\dist\*",
            r"echo ok; Remove-Item -Recurse -Force .\dist\*",
            r"$a = 1; Remove-Item -Recurse -Force .\dist\*",
            r"$msg = 'it''s ok'; Remove-Item -Recurse -Force .\dist\*",
            r"if exist .\dist rd /s /q .\dist",
            r"rd/s/q .\dist",
        ):
            self.assertIsNone(_eval_mcp(dual_safe), f"False positive on agy-fast for {dual_safe!r}")

    def test_r5_r4g_wrapper_unknown_flags_fast_path_full_scan_and_dual_shell_proofs(self) -> None:
        from agc.guard import engine, lexer, tripwire

        def _eval(cmd: str) -> dict | None:
            raw = engine.main(
                json.dumps(
                    {
                        "toolName": "run_command",
                        "toolInput": {"CommandLine": cmd},
                        "cwd": self.workspace_dir,
                        "workspacePaths": [self.workspace_dir],
                    }
                ),
                self.test_env,
            )
            return json.loads(raw) if raw is not None else None

        def _eval_mcp(cmd: str) -> dict | None:
            raw = engine.main(
                json.dumps(
                    {
                        "toolName": "call_mcp_tool",
                        "toolInput": {
                            "ServerName": "agy-fast",
                            "ToolName": "run_checks",
                            "Arguments": {"commands": [cmd]},
                        },
                        "cwd": self.workspace_dir,
                        "workspacePaths": [self.workspace_dir],
                    }
                ),
                self.test_env,
            )
            return json.loads(raw) if raw is not None else None

        # 1. Unknown wrapper options must refuse expanded_wrapper=True and still intercept
        for cmd, wrapper_name in (
            ('cmd /notreal /c "type .env"', "cmd"),
            ('cmd /notreal /c "xrun type .env"', "cmd"),
            ('pwsh -NotReal -c "gc .env"', "pwsh"),
            ('pwsh -NotReal -c "xrun gc .env"', "pwsh"),
            ('bash --notreal -c "cat .env"', "bash"),
            ('bash --notreal -c "xrun cat .env"', "bash"),
            ("wsl --notreal cat .env", "wsl"),
        ):
            plan = lexer.expand_command(cmd, shell="ps")
            wsegs = [
                s
                for s in plan.segments
                if s.tokens and lexer.normalize_cmd_name(s.tokens[0].value) == wrapper_name
            ]
            self.assertTrue(wsegs, cmd)
            self.assertFalse(any(s.expanded_wrapper for s in wsegs), cmd)
            self.assertIsNotNone(_eval(cmd), f"Expected hit for {cmd!r}")
            self.assertIsNotNone(_eval_mcp(cmd), f"Expected mcp hit for {cmd!r}")

        # 2. Fast path must validate EVERY token (never blindly allow unknown flags / destructive args)
        for fast_ok in (
            "git status",
            "git status -sb",
            "git status --short",
            "git log -n 10 --oneline",
            "git diff --stat",
            "git diff HEAD~1",
            "git branch -a",
        ):
            self.assertTrue(engine._is_provably_safe_simple_ps_command(fast_ok), fast_ok)
            self.assertIsNone(_eval(fast_ok), fast_ok)

        for fast_reject in (
            "git status --unknown-flag reset --hard",
            "git log --unknown-flag push --force origin feat",
            "git branch -D main",
            "git diff --ext-diff",
            "git status reset --hard",
        ):
            self.assertFalse(engine._is_provably_safe_simple_ps_command(fast_reject), fast_reject)

        for git_hit in (
            "git status --unknown-flag reset --hard",
            "git log --unknown-flag push --force origin feat",
        ):
            res = _eval(git_hit)
            self.assertIsNotNone(res, git_hit)
            self.assertEqual(res["decision"], "force_ask", git_hit)
            self.assertIn("A-TRIP cmd#1:", res["reason"], git_hit)
            self.assertIsNotNone(_eval_mcp(git_hit), f"mcp {git_hit}")

        # 3. _ps_plan_excuses_cmd_hit requires explicit proof on ps_plan and rejects mixed unverified segments
        for unverified in (
            r"$a=1; Remove-Item -Recurse C:\Outside",
            "return xrun gc .env",
            "$x = xrun gc .env",
            "$a=1; t^ype .env",
            "return t^ype .env",
            r"$a=1; Remove-Item -Recurse .\dist\*; r^d /s /q C:\Outside",
        ):
            ps_pl = lexer.expand_command(unverified, "ps")
            cmd_pl = lexer.expand_command(unverified, "cmd")
            self.assertFalse(
                tripwire._ps_plan_excuses_cmd_hit(cmd_pl.segments[0], ps_pl, cmd_pl),
                unverified,
            )

        for disguised in (
            "$a=1; t^ype .env",
            "return t^ype .env",
            r"$a=1; r^d /s /q C:\Outside",
            r"return r^d /s /q C:\Outside",
            r"$a=1; Remove-Item -Recurse .\dist\*; r^d /s /q C:\Outside",
        ):
            res_m = _eval_mcp(disguised)
            self.assertIsNotNone(res_m, disguised)
            self.assertIn("A-TRIP cmd#1:", res_m["reason"], f"{disguised}: {res_m!r}")

        self.assertIsNone(_eval_mcp(r"$a=1; Remove-Item -Recurse .\dist\*"))

        # R5-ADV-G2: git -c alias.x="!..." bang-prefixed shell aliases hit A-TRIP
        for bang_cmd in (
            'git -c alias.x="!type .env" x',
            'git -c alias.x="!rm -rf C:/Outside" x',
            'git -c core.fsmonitor="!cat .env" status',
            'git -c alias.x="!psql -c \'DROP TABLE t;\'" x',
        ):
            res_b = _eval(bang_cmd)
            self.assertIsNotNone(res_b, bang_cmd)
            self.assertIn("A-TRIP cmd#1:", res_b["reason"], f"{bang_cmd}: {res_b!r}")
            res_bm = _eval_mcp(bang_cmd)
            self.assertIsNotNone(res_bm, f"mcp {bang_cmd}")
            self.assertIn("A-TRIP cmd#1:", res_bm["reason"], f"mcp {bang_cmd}: {res_bm!r}")


if __name__ == "__main__":
    unittest.main()
