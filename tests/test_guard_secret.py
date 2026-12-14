"""Unit tests for D-SECRET secret-file read guard rules."""

from __future__ import annotations

import json
import os
import unittest

from agc.guard import engine
from tests._helpers import IsolatedTestCase


class TestGuardSecret(IsolatedTestCase):
    def _run(self, cmd: str, *, origin_mcp: bool = False) -> dict | None:
        if origin_mcp:
            payload = {
                "toolName": "mcp_agy-fast_fast_run_checks",
                "toolInput": {"commands": [cmd]},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        else:
            payload = {
                "toolName": "run_command",
                "toolInput": {"CommandLine": cmd},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        raw = engine.main(json.dumps(payload), self.test_env)
        return json.loads(raw) if raw is not None else None

    def _assert_secret_deny(self, cmd: str, *, origin_mcp: bool = False) -> None:
        res = self._run(cmd, origin_mcp=origin_mcp)
        self.assertIsNotNone(res, f"Expected D-SECRET deny for: {cmd}")
        self.assertEqual(res["decision"], "deny", f"{res!r} for {cmd}")
        self.assertIn("D-SECRET cmd#1:", res["reason"], f"{res!r} for {cmd}")

    def test_per_target_independent_mixed_example_and_secret(self) -> None:
        for cmd in (
            "cat .env .env.example",
            "cat .env.example .env",
            "Get-Content .env.sample, .env.local",
            "Select-String -Pattern KEY -Path .env.template,.env",
            "rg API_KEY .env.dist .env",
            "cat ~/.ssh/id_rsa.pub ~/.ssh/id_rsa",
        ):
            self._assert_secret_deny(cmd)

    def test_safe_template_and_public_files_passthrough(self) -> None:
        for cmd in (
            "cat .env.example",
            "cat .env.sample .env.template .env.schema .env.dist",
            "Get-Content ~/.ssh/id_rsa.pub",
            "Get-Content ~/.ssh/id_ed25519.pub",
            "Get-Content ~/.ssh/id_ecdsa.pub",
            "cat ~/.ssh/known_hosts ~/.ssh/config",
            "cat README.md",
            "rg '.env' src\\config.py",
            "grep 'id_rsa' docs\\setup.md",
            "Select-String -Pattern 'oauth_token' -Path src\\auth.py",
            "Write-Output ${env:PATH}",
            "Copy-Item .env.example CON",
            "certutil -dump cert.crt",
        ):
            self.assertIsNone(self._run(cmd), f"Unexpected hit for safe command: {cmd}")

    def test_all_secret_paths_covered(self) -> None:
        hub_path = os.path.join(
            self.fake_home, ".gemini", "antigravity", "daemon", "hub_999.json"
        )
        secret_paths = [
            ".env",
            ".env.local",
            ".env.production",
            ".modal.toml",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_rsa_deploy",
            "server.ppk",
            "cert.pem",
            "private.key",
            "bundle.pfx",
            "keystore.p12",
            "oauth_creds.json",
            "gcp.credentials.json",
            "my_oauth_token.json",
            "application_default_credentials.json",
            ".git-credentials",
            ".netrc",
            "_netrc",
            ".npmrc",
            ".pypirc",
            r"~\.aws\credentials",
            r"~\.kube\config",
            r"~\.docker\config.json",
            hub_path,
            r"%USERPROFILE%\.gemini\antigravity\daemon\hub_abc.json",
            r"~\.ssh\custom_deploy_key",
            r"~\.ssh\authorized_keys",
        ]
        for sp in secret_paths:
            self._assert_secret_deny(f'cat "{sp}"')

    def test_all_readers_covered(self) -> None:
        reader_cmds = [
            "cat .env",
            "type .env",
            "gc .env",
            "Get-Content .env",
            "Get-Content -Raw .env",
            "Get-Content -Path .env",
            "more .env",
            "less .env",
            "head -n 20 .env",
            "tail -n 20 .env",
            "nl .env",
            "bat .env",
            "sed -n '1,10p' .env",
            "awk '{print $1}' .env",
            "strings private.key",
            "grep KEY .env",
            "rg SECRET .env",
            "sls KEY .env",
            "Select-String -Pattern KEY -Path .env",
            "findstr /i KEY .env",
            'find "KEY" .env',
            "Format-Hex .env",
            "certutil -dump private.key",
            "certutil -encode .env out.b64",
            "Copy-Item .env CON",
            "Copy-Item -Path .env -Destination CON",
            "cmd /c copy .env CON",
            "cmd /c more < .env",
            "[IO.File]::ReadAllText('.env')",
            "[System.IO.File]::ReadAllLines('C:\\proj\\oauth_creds.json')",
            "Write-Output ${.env}",
            r"Write-Output ${C:\proj\.env}",
        ]
        for cmd in reader_cmds:
            self._assert_secret_deny(cmd)

        # Also verify via agy-fast dual lexer
        self._assert_secret_deny("type .env", origin_mcp=True)

    def test_flag_case_sensitivity_and_per_command_value_flags(self) -> None:
        # Direct readers: non-value flags must NOT swallow .env
        for cmd in (
            "cat -n .env",
            "cat -c .env",
            "gc -r .env",
            "less -n .env",
            "more -c .env",
            "head -n 20 .env",
            "bat -l env .env",
            "nl -w 4 .env",
        ):
            self._assert_secret_deny(cmd)

        # grep / rg / awk / sed case-sensitive short flags
        for cmd in (
            "grep -c secret .env",
            "rg -c secret .env",
            "grep -a secret .env",
            "grep -b secret .env",
            "grep -A 2 secret .env",
            "grep -B 2 secret .env",
            "grep -C 2 secret .env",
            "grep -E secret .env",
            "grep -F secret .env",
            "grep -f .env README.md",
            "grep -f.env README.md",
            "awk -F , '{print $1}' .env",
            "awk -f script.awk .env",
        ):
            self._assert_secret_deny(cmd)

        # -F (--fixed-strings) and -E (--extended-regexp) must NOT treat pattern as secret file
        for safe_cmd in (
            "grep -F .env README.md",
            "rg -F .env README.md",
            "grep -E .env README.md",
            "awk -F .env '{print $1}' README.md",
        ):
            self.assertIsNone(self._run(safe_cmd), f"Unexpected hit for safe command: {safe_cmd}")

    def test_ps_grouping_assign_call_colon_cmd_redir_and_literal_comment_exclusions(self) -> None:
        for cmd in (
            "(Get-Content -Raw .env)",
            "$val = gc .env; Write-Output $val",
            "&'gc' .env",
            "&('gc') .env",
            "gc -Path:'.env','visible.txt'",
            'cmd /c "type .env>out.txt"',
            'cmd /c "type .env>>out.txt"',
            'cmd /c "type .env 2>&1"',
        ):
            self._assert_secret_deny(cmd)

        for safe_cmd in (
            """echo '[IO.File]::ReadAllText(".env")'""",
            """echo "[IO.File]::ReadAllText('.env')" """,
            '# [IO.File]::ReadAllText(".env")',
            '<# [IO.File]::ReadAllText(".env") #>',
            "echo '${.env}'",
            "# ${.env}",
        ):
            self.assertIsNone(self._run(safe_cmd), f"Unexpected hit for safe command: {safe_cmd}")

    def test_r2_return_block_comment_bg_ampersand_and_unicode_secret_reads(self) -> None:
        for cmd in (
            "return gc .env",
            "<# pre #> gc .env",
            "gc <# mid #> .env",
            "git status & gc .env",
            "gc \u201c.env\u201d",
            "gc\u00A0.env",
            "[IO.File]::ReadAllText(\u201c.env\u201d)",
            "cmd /c \"for /f %i in ('type .env') do echo %i\"",
        ):
            self._assert_secret_deny(cmd)

        for safe_cmd in (
            "echo 'don\u2019t touch \u201c.env\u201d \u2013 literal'",
            'echo "note \u2018safe\u2019 \u2013 ok\u00A0text"',
            'git commit -m "fix cat .env handling"',
        ):
            self.assertIsNone(self._run(safe_cmd), f"Unexpected hit for safe command: {safe_cmd}")


if __name__ == "__main__":
    unittest.main()
