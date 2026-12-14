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
            "Write-Output ${env:PATH}",
            "Copy-Item .env.example CON",
            "certutil -dump cert.crt",
        ):
            self.assertIsNone(self._run(cmd), f"Unexpected hit for safe command: {cmd}")

        # R6 Rule 2: reader + secret path token unconditionally triggers A-TRIP (not D-SECRET)
        for trip_cmd in (
            "rg '.env' src\\config.py",
            "grep 'id_rsa' docs\\setup.md",
            "Select-String -Pattern 'oauth_token' -Path src\\auth.py",
        ):
            res_t = self._run(trip_cmd)
            self.assertIsNotNone(res_t, trip_cmd)
            self.assertEqual(res_t["decision"], "force_ask", f"{trip_cmd}: {res_t!r}")
            self.assertIn("A-TRIP cmd#1:", res_t["reason"], f"{trip_cmd}: {res_t!r}")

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

        # Safe non-secret pattern searches stay 0B
        for safe_cmd in (
            "awk -F , '{print $1}' README.md",
            "grep -F foo README.md",
            "rg -F bar README.md",
        ):
            self.assertIsNone(self._run(safe_cmd), f"Unexpected hit for safe command: {safe_cmd}")

        # R6 Rule 2: reader + secret path token unconditionally triggers A-TRIP (never D-SECRET / never 0B)
        for uncond_trip in (
            "grep -F .env README.md",
            "rg -F .env README.md",
            "grep -E .env README.md",
            "awk -F .env '{print $1}' README.md",
        ):
            res_t = self._run(uncond_trip)
            self.assertIsNotNone(res_t, uncond_trip)
            self.assertEqual(res_t["decision"], "force_ask", f"{uncond_trip}: {res_t!r}")
            self.assertIn("A-TRIP cmd#1:", res_t["reason"], f"{uncond_trip}: {res_t!r}")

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
            'git commit -m "chore: update docs"',
        ):
            self.assertIsNone(self._run(safe_cmd), f"Unexpected hit for safe command: {safe_cmd}")

        # R6 Rule 2: non-print command mentioning reader + secret path triggers unconditional A-TRIP
        res_gc = self._run('git commit -m "fix cat .env handling"')
        self.assertIsNotNone(res_gc)
        self.assertEqual(res_gc["decision"], "force_ask")
        self.assertIn("A-TRIP cmd#1:", res_gc["reason"])

    def test_r3_n4_dynamic_targets_n6_for_limits_and_n7_call_redirs(self) -> None:
        from agc.guard import lexer

        # N4: Dynamic/unresolved reader targets must NEVER be exempted by A-TRIP
        dynamic_cases = (
            "gc (Join-Path . .env)",
            "Get-Content -Path (Join-Path $PWD '.env')",
            "Get-Content -LiteralPath (Join-Path $PWD '.env')",
            "gc (Resolve-Path .env)",
            'gc "$(Join-Path . .env)"',
            "gc (Get-Item .env).FullName",
            "gc .env.example, (Join-Path . .env)",
            r"Get-Content -Path .\* -Include .env",
            "rg KEY (Join-Path . .env)",
            "Select-String -Pattern KEY -Path (Join-Path . .env)",
            "certutil -dump (Join-Path . .env)",
        )
        for cmd in dynamic_cases:
            for mcp in (False, True):
                res = self._run(cmd, origin_mcp=mcp)
                self.assertIsNotNone(res, f"Expected hit for dynamic target ({mcp=}): {cmd}")
                self.assertIn(
                    res["decision"],
                    ("deny", "force_ask"),
                    f"Unexpected decision for {cmd}: {res!r}",
                )
                self.assertTrue(
                    "D-SECRET cmd#" in res["reason"] or "A-TRIP cmd#" in res["reason"],
                    f"Expected D-SECRET or A-TRIP for {cmd} ({mcp=}), got {res!r}",
                )

        # Static non-secret targets & regex search patterns remain 0-byte passthrough
        for safe_cmd in (
            "gc README.md",
            "Get-Content .env.example",
            "gc ('README' + '.md')",
            "rg '(foo|bar)$' src/",
            "awk '{print $1}' .env.example",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)
            self.assertIsNone(self._run(safe_cmd, origin_mcp=True), f"mcp {safe_cmd}")

        # N6: cmd FOR static list up to 64 items inspected; >64 emits A-UNCHK and never sets expanded_wrapper
        cmd_17 = 'cmd /c "for %i in (f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 .env) do type %i"'
        self._assert_secret_deny(cmd_17, origin_mcp=False)
        self._assert_secret_deny(cmd_17, origin_mcp=True)

        items_64_env = " ".join([*(f"f{i}" for i in range(63)), ".env"])
        self._assert_secret_deny(f'cmd /c "for %i in ({items_64_env}) do type %i"')

        items_70_prefix_env = " ".join(["f0", ".env", *(f"f{i}" for i in range(2, 70))])
        self._assert_secret_deny(f'cmd /c "for %i in ({items_70_prefix_env}) do type %i"')

        items_70_safe = " ".join(f"f{i}" for i in range(70))
        cmd_70 = f'cmd /c "for %i in ({items_70_safe}) do type %i"'
        for mcp in (False, True):
            res_70 = self._run(cmd_70, origin_mcp=mcp)
            self.assertIsNotNone(res_70, f"Expected A-UNCHK for 70-item FOR ({mcp=})")
            self.assertEqual(res_70["decision"], "force_ask")
            self.assertIn("A-UNCHK cmd#1:", res_70["reason"])

        plan_70 = lexer.expand_command(f"for %i in ({items_70_safe}) do type %i", shell="cmd")
        self.assertTrue(plan_70.uncheckable_notes)
        self.assertFalse(plan_70.segments[0].expanded_wrapper)

        nested_10x10 = (
            'cmd /c "for %i in (a b c d e f g h i j) do '
            'for %j in (0 1 2 3 4 5 6 7 8 9) do type %i%j"'
        )
        res_nested = self._run(nested_10x10)
        self.assertIsNotNone(res_nested)
        self.assertEqual(res_nested["decision"], "force_ask")
        self.assertIn("A-UNCHK cmd#1:", res_nested["reason"])

        self.assertIsNone(self._run('cmd /c "for %i in (f0 f1 f2 f3 f4) do type %i"'))

        # R3-ADV-G2: cmd FOR /R static set & limit enforcement
        self._assert_secret_deny('cmd /c "for /r %i in (.env) do type %i"', origin_mcp=False)
        self._assert_secret_deny('cmd /c "for /r . %i in (.env) do type %i"', origin_mcp=True)
        res_for_r_70 = self._run(f'cmd /c "for /r . %i in ({items_70_safe}) do type %i"')
        self.assertIsNotNone(res_for_r_70)
        self.assertEqual(res_for_r_70["decision"], "force_ask")
        self.assertIn("A-UNCHK cmd#1:", res_for_r_70["reason"])
        self.assertIsNone(self._run('cmd /c "for /r . %i in (README.md) do type %i"'))

        # N7: cmd CALL wrapper (case-insensitive, chained) + adjacent redirections
        for cmd in (
            'cmd /c "call type .env>out.txt"',
            'cmd /c "CALL CALL type .env>out.txt"',
            'cmd /c "call c^all type .env>>out.txt"',
            'cmd /c "call type .env 2>&1"',
            'cmd /c "call type<.env"',
        ):
            self._assert_secret_deny(cmd)

        for trip_cmd in (
            'cmd /c "call xrun type .env>out.txt"',
            'cmd /c "call xrun type id_ed25519>out.txt"',
            'cmd /c "call xrun type key.p12>out.txt"',
            'cmd /c "call xrun type .env 1>out.txt"',
            'cmd /c "call xrun type .env 2>err.txt"',
        ):
            res_t = self._run(trip_cmd)
            self.assertIsNotNone(res_t, trip_cmd)
            self.assertEqual(res_t["decision"], "force_ask", f"{trip_cmd}: {res_t!r}")
            self.assertIn("A-TRIP cmd#1:", res_t["reason"], f"{trip_cmd}: {res_t!r}")

        for safe_call in (
            'cmd /c "call echo hello>out.txt"',
            "call echo hello>out.txt",
        ):
            self.assertIsNone(self._run(safe_call), safe_call)
            self.assertIsNone(self._run(safe_call, origin_mcp=True), f"mcp {safe_call}")

    def test_r4_r3e_combined_flags_pipeline_and_r3g_cmd_for_modifiers(self) -> None:
        from agc.guard import lexer, rules_secret

        # R3E: combined short flags with attached -e/-f and unknown flags
        for cmd in (
            "rg -nefoo .env README.md",
            "grep -iefoo .env",
            "rg -nf.env README.md",
            "grep -nf.env README.md",
            "sed -ne'1p' .env",
            "Get-Item .env | Get-Content",
            "gi .env | gc",
            "Get-ChildItem .env | cat",
            "gci .env | type",
            "ls .env | Get-Content",
            "dir .env | gc",
            "Get-ChildItem -Filter .env | Get-Content",
            "Get-Item .env | Where-Object { $_ } | Get-Content",
            "Resolve-Path .env | Get-Content",
        ):
            self._assert_secret_deny(cmd)

        for trip_cmd in (
            "rg -nefoo (Join-Path . .env)",
            "rg -Zfoo .env",
            "grep --unknown-opt .env",
            "Get-Item (Join-Path . .env) | Get-Content",
            "Get-Item .env | xrun Get-Content",
            "Get-Item .env | ForEach-Object { Get-Content $_ }",
        ):
            res = self._run(trip_cmd)
            self.assertIsNotNone(res, trip_cmd)
            self.assertEqual(res["decision"], "force_ask", f"{trip_cmd}: {res!r}")
            self.assertIn("A-TRIP cmd#1:", res["reason"], f"{trip_cmd}: {res!r}")

        # Positive-proof invariants: empty targets, pipe-in, unknown flags, dynamic args NEVER sign verified_secret_safe
        for unverified in (
            "rg -nefoo",
            "rg -Zfoo README.md",
            "Get-ChildItem | gc",
            "Get-Item README.md | Get-Content",
            "cat $file",
            "rg -nefoo (Join-Path . README.md)",
        ):
            plan = lexer.expand_command(unverified, shell="ps")
            rules_secret.evaluate(plan, unit_base=self.workspace_dir, environ=self.test_env)
            reader_segs = [
                s
                for s in plan.segments
                if s.tokens and lexer.normalize_cmd_name(s.tokens[0].value) in ("rg", "gc", "get-content", "cat")
            ]
            self.assertTrue(reader_segs, unverified)
            for rseg in reader_segs:
                self.assertFalse(rseg.verified_secret_safe, unverified)

        # Safe controls stay 0B
        for safe_cmd in (
            "rg -nefoo README.md",
            "grep -iefoo README.md",
            "Get-Item README.md | Get-Content",
            "Get-ChildItem .env.example | Get-Content",
            'Write-Output "ok"',
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

        # R6 Rule 2: grep -F .env README.md hits unconditional A-TRIP
        res_gf = self._run("grep -F .env README.md")
        self.assertIsNotNone(res_gf)
        self.assertEqual(res_gf["decision"], "force_ask")
        self.assertIn("A-TRIP cmd#1:", res_gf["reason"])

        # R3G: cmd FOR %~<var> quote-strip substitution vs unreplaced modifiers -> A-UNCHK & expanded_wrapper=False
        for cmd in (
            'cmd /c "for /r %i in (.env) do type %~i"',
            'cmd /c "for %i in (.env) do call type %~i>log"',
            'cmd /c "for %i in (.env) do type %%~i"',
            'cmd /c "for %i in (.env) do type %~i & echo %~fi"',
        ):
            self._assert_secret_deny(cmd)

        for mod_cmd in (
            'cmd /c "for %i in (.env) do type %~fi"',
            'cmd /c "for %i in (.env) do type %~nxi"',
            'cmd /c "for %i in (.env) do type %~$PATH:i"',
            'cmd /c "for %f in (.env) do type %~ff"',
        ):
            res_m = self._run(mod_cmd)
            self.assertIsNotNone(res_m, mod_cmd)
            self.assertEqual(res_m["decision"], "force_ask", f"{mod_cmd}: {res_m!r}")
            self.assertIn("A-UNCHK cmd#1:", res_m["reason"], f"{mod_cmd}: {res_m!r}")
            plan_m = lexer.expand_command(mod_cmd, shell="ps")
            for_segs = [
                s
                for s in plan_m.segments
                if s.shell == "cmd" and s.tokens and lexer.normalize_cmd_name(s.tokens[0].value) == "for"
            ]
            self.assertTrue(for_segs, mod_cmd)
            for fseg in for_segs:
                self.assertFalse(fseg.expanded_wrapper, mod_cmd)

        self.assertIsNone(self._run('cmd /c "for %i in (README.md) do type %~i"'))

        # R4-ADV-G1: cmd FOR /F native file-reading set (plain & usebackq)
        for cmd in (
            'cmd /c "for /f %i in (.env) do echo %i"',
            """cmd /c 'for /f "delims=" %i in (.env) do echo %i'""",
            """cmd /c 'for /f "usebackq delims=" %i in (".env") do echo %i'""",
            """cmd /c 'for /f "usebackq" %i in ("a.txt" ".env") do echo %i'""",
        ):
            self._assert_secret_deny(cmd)
            self._assert_secret_deny(cmd, origin_mcp=True)

        for safe_for_f in (
            'cmd /c "for /f %i in (README.md) do echo %i"',
            """cmd /c 'for /f "delims=" %i in (README.md) do echo %i'""",
            """cmd /c 'for /f "delims=" %i in ("literal text") do echo %i'""",
        ):
            self.assertIsNone(self._run(safe_for_f), safe_for_f)

        # Without usebackq, "literal .env" is not D-SECRET, but unverified for /f mentioning .env hits A-TRIP
        res_for_lit = self._run("""cmd /c 'for /f "delims=" %i in ("literal .env") do echo %i'""")
        self.assertIsNotNone(res_for_lit)
        self.assertEqual(res_for_lit["decision"], "force_ask")
        self.assertIn("A-TRIP cmd#1:", res_for_lit["reason"])

        # R4-ADV-G2: Same-command variable indirection across PS, cmd, POSIX, and cross-shell $env:
        for indir_cmd in (
            "$p='.env'; cat $p",
            "$p='.env'; Get-Content $p",
            "$p='.env'; rg foo $p",
            "$p='.env'; $q=$p; cat $q",
            "$a='.'; $b='env'; cat \"$a$b\"",
            "Set-Variable p .env; Get-Content $p",
            "$c='cat'; $p='.env'; & $c $p",
            "$env:F='.env'; cmd /c \"type %F%\"",
            'cmd /c "set F=.env && type %F%"',
            'cmd /c "set F=.env && for /f %i in (%F%) do echo %i"',
            'bash -c "p=.env; cat $p"',
            'bash -c "export p=.env; cat $p"',
        ):
            res_i = self._run(indir_cmd)
            self.assertIsNotNone(res_i, indir_cmd)
            self.assertIn(res_i["decision"], ("deny", "force_ask"), f"{indir_cmd}: {res_i!r}")
            self.assertTrue(
                "D-SECRET cmd#" in res_i["reason"] or "A-TRIP cmd#" in res_i["reason"],
                f"{indir_cmd}: {res_i!r}",
            )

        for safe_indir in (
            "$p='README.md'; cat $p",
            "$p='.env'; echo $p",
        ):
            self.assertIsNone(self._run(safe_indir), safe_indir)

        # R6 Rule 2: multi-segment command with .env + reader is NOT a single pure print -> A-TRIP
        res_multi = self._run("echo 'never read .env'; cat README.md")
        self.assertIsNotNone(res_multi)
        self.assertEqual(res_multi["decision"], "force_ask")
        self.assertIn("A-TRIP cmd#1:", res_multi["reason"])

    def test_r5_r4d_dynamic_wrapper_splat_piped_var_and_r4e_file_opts_script_readers(self) -> None:
        from agc.guard import lexer, rules_secret

        # R4D: PS double-quoted strings / expandable here-strings containing '$' or '`' are dynamic,
        # while single-quoted strings / @'...'@ remain static.
        for dyn_cmd in (
            '$p=".env"; cmd /c "type $p"',
            "$p='.env'; cmd /c \"type $p\"",
            "$p='.env'; cmd /c \"for /f %i in ($p) do echo %i\"",
            "$p='.env'; cmd /c @\"\ntype $p\n\"@",
            "$p='.env'; pwsh -c \"gc $p\"",
            "$p='.env'; bash -c \"cat $p\"",
            "$p='.env'; wsl cat $p",
            "$p='.env'; Start-Process cmd -ArgumentList \"/c type $p\"",
            "$p='.env'; iex \"gc $p\"",
            "$p='.env'; node mcp-server.mjs --cli check \"type $p\"",
            "$opts=@{Path='.env'}; Get-Content @opts",
            "$p='.env'; Get-Item $p | Get-Content",
            "$p='.env'; $p | Get-Content",
            "$p='.env'; $p | ForEach-Object { Get-Content $_ }",
            "bash -c 'cat \"$1\"' _ .env",
        ):
            for mcp in (False, True):
                res = self._run(dyn_cmd, origin_mcp=mcp)
                self.assertIsNotNone(res, f"Expected hit ({mcp=}) for: {dyn_cmd}")
                self.assertTrue(
                    any(r in res["reason"] for r in ("D-SECRET cmd#", "A-TRIP cmd#", "A-UNCHK cmd#")),
                    f"Unexpected hit ({mcp=}) for {dyn_cmd}: {res!r}",
                )

        # Wrapper expanded_wrapper=False invariant for dynamic PS double-quoted / expandable here-string payloads
        for wrap_cmd, wname in (
            ("$p='.env'; cmd /c \"type $p\"", "cmd"),
            ("$p='.env'; cmd /c @\"\ntype $p\n\"@", "cmd"),
            ('cmd /c "t`ype .env"', "cmd"),
            ("$p='.env'; pwsh -c \"gc $p\"", "pwsh"),
            ("$p='.env'; bash -c \"cat $p\"", "bash"),
        ):
            pl = lexer.expand_command(wrap_cmd, shell="ps")
            wsegs = [
                s
                for s in pl.segments
                if s.tokens and lexer.normalize_cmd_name(s.tokens[0].value) == wname
            ]
            self.assertTrue(wsegs, wrap_cmd)
            self.assertFalse(any(s.expanded_wrapper for s in wsegs), wrap_cmd)

        # Static single-quoted and non-dynamic double-quoted wrapper controls stay 0B
        for safe_wrap in (
            "$p='README.md'; cmd /c \"type $p\"",
            'cmd /c "type README.md"',
            "cmd /c @'\ntype README.md\n'@",
            "$opts=@{Path='README.md'}; Get-Content @opts",
            "$p='README.md'; Get-Item $p | Get-Content",
            "$p='README.md'; $p | Get-Content",
        ):
            self.assertIsNone(self._run(safe_wrap), safe_wrap)
            self.assertIsNone(self._run(safe_wrap, origin_mcp=True), f"mcp {safe_wrap}")

        # R4E: file-valued options directly trigger D-SECRET (and never verified_secret_safe)
        for direct_secret_opt in (
            "rg --ignore-file .env foo README.md",
            "rg --ignore-file=.env foo README.md",
            "grep --exclude-from=.env foo README.md",
            "grep --exclude-from .env foo README.md",
            "grep --include-from=.env foo README.md",
            "grep --regexp-file=.env README.md",
            "rg --files-from=.env foo",
            "less -T .env README.md",
            "less --tag-file=.env README.md",
        ):
            self._assert_secret_deny(direct_secret_opt)
            self._assert_secret_deny(direct_secret_opt, origin_mcp=True)

        # Dynamic file-valued option refuses verified_secret_safe
        pl_dyn_opt = lexer.expand_command("rg --ignore-file $f foo README.md", shell="ps")
        rules_secret.evaluate(pl_dyn_opt, unit_base=self.workspace_dir, environ=self.test_env)
        self.assertFalse(any(s.verified_secret_safe for s in pl_dyn_opt.segments))

        # R4E: script-language readers NEVER sign verified_secret_safe and intercept secret reads
        for script_cmd in (
            "sed -e 'r .env' README.md",
            "sed 'r .env' README.md",
            'awk \'BEGIN{getline x < ".env"; print x}\' README.md',
            "perl -e 'open my $f, \".env\"; print <$f>'",
            "perl -E 'say qx(cat .env)'",
            "python -c \"print(open('.env').read())\"",
            "node -e \"console.log(require('fs').readFileSync('.env','utf8'))\"",
            "ruby -e 'puts File.read(\".env\")'",
            "bat --pager='cat .env' README.md",
        ):
            pl = lexer.expand_command(script_cmd, shell="ps")
            rules_secret.evaluate(pl, unit_base=self.workspace_dir, environ=self.test_env)
            self.assertFalse(any(s.verified_secret_safe for s in pl.segments), script_cmd)
            for mcp in (False, True):
                res = self._run(script_cmd, origin_mcp=mcp)
                self.assertIsNotNone(res, f"Expected hit ({mcp=}) for {script_cmd}")
                self.assertTrue(
                    "A-TRIP cmd#" in res["reason"] or "D-SECRET cmd#" in res["reason"],
                    f"Unexpected hit ({mcp=}) for {script_cmd}: {res!r}",
                )

        # R4E safe controls stay strict 0B
        for safe_r4e in (
            "rg --ignore-file .gitignore foo README.md",
            "grep --exclude-from=.gitignore foo README.md",
            "sed -e 's/a/b/' README.md",
            "awk '{print $1}' .env.example",
            "python -c \"print('hello')\"",
            "node -e \"console.log('ok')\"",
        ):
            self.assertIsNone(self._run(safe_r4e), safe_r4e)
            self.assertIsNone(self._run(safe_r4e, origin_mcp=True), f"mcp {safe_r4e}")

    def test_r6_r5d_quoted_secret_flags_and_r5e_powershell_scoped_vars(self) -> None:
        # R5D: quoted file-valued secret options dequoted in lexer and directly denied (D-SECRET)
        for quoted_opt_cmd in (
            "rg '--file=.env' README.md",
            "grep '-f.env' README.md",
            "grep '--exclude-from=.env' foo README.md",
            "rg '--ignore-file=.env' foo README.md",
            "grep '--include-from=.env' foo README.md",
            "sed '--file=.env' README.md",
            "awk '-f.env' README.md",
        ):
            self._assert_secret_deny(quoted_opt_cmd, origin_mcp=False)
            self._assert_secret_deny(quoted_opt_cmd, origin_mcp=True)

        self.assertIsNone(self._run("rg '--ignore-file=.gitignore' foo README.md"))
        self.assertIsNone(self._run("rg '--ignore-file=.gitignore' foo README.md", origin_mcp=True))

        # R5E: PowerShell scoped variable prefixes normalized in lexer & tripwire
        for scoped_cmd in (
            "$local:p='.env'; Get-Content $p",
            "$script:p='.env'; Get-Content $p",
            "$global:p='.env'; Get-Content $p",
            "$private:p='.env'; Get-Content $p",
            "$using:p='.env'; Get-Content $p",
            "$env:p='.env'; Get-Content $env:p",
            "$env:p='.env'; Get-Content $p",
            "$local:p='.env'; cat $local:p",
            "$local:p='.env'; Get-Content $script:p",
            "Set-Variable -Scope Global p '.env'; Get-Content $p",
        ):
            for mcp in (False, True):
                res = self._run(scoped_cmd, origin_mcp=mcp)
                self.assertIsNotNone(res, f"Expected hit ({mcp=}) for {scoped_cmd}")
                self.assertTrue(
                    "A-TRIP cmd#1:" in res["reason"] or "D-SECRET cmd#1:" in res["reason"],
                    f"Unexpected hit ({mcp=}) for {scoped_cmd}: {res!r}",
                )

        for safe_scoped in (
            "$local:p='README.md'; Get-Content $p",
            "$script:p='README.md'; cat $script:p",
            "$global:p='README.md'; Get-Content $p",
        ):
            self.assertIsNone(self._run(safe_scoped), safe_scoped)
            self.assertIsNone(self._run(safe_scoped, origin_mcp=True), f"mcp {safe_scoped}")


if __name__ == "__main__":
    unittest.main()
