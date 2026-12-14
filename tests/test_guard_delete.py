"""Unit tests for recursive deletion guard rules (D-CRIT, D-OUT, A-ROOT, A-UNRES) & lexers."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import unittest
from unittest import mock

from agc.guard import engine
from tests._helpers import IsolatedTestCase


def _ps_b64(cmd: str) -> str:
    return base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")


class TestGuardDelete(IsolatedTestCase):
    def _run(
        self,
        cmd: str,
        *,
        model_cwd: str | None = None,
        event_cwd: str | None = None,
        workspace_paths: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict | None:
        tool_input: dict[str, str] = {"CommandLine": cmd}
        if model_cwd is not None:
            tool_input["Cwd"] = model_cwd
        payload: dict[str, object] = {
            "toolName": "run_command",
            "toolInput": tool_input,
            "cwd": self.workspace_dir if event_cwd is None else event_cwd,
            "workspacePaths": [self.workspace_dir] if workspace_paths is None else workspace_paths,
        }
        raw = engine.main(json.dumps(payload), env or self.test_env)
        return json.loads(raw) if raw is not None else None

    def _assert_hit(self, res: dict | None, decision: str, rule_id: str, msg: str = "") -> None:
        self.assertIsNotNone(res, f"Expected {decision}/{rule_id}, got passthrough. {msg}")
        self.assertEqual(res["decision"], decision, f"{res!r} {msg}")
        self.assertIn(f"{rule_id} cmd#", res["reason"], f"{res!r} {msg}")

    def test_d_crit_exact_and_subtree_paths(self) -> None:
        cases = [
            r"Remove-Item -Recurse C:\\",
            r"Remove-Item -Recurse D:\*",
            r"Remove-Item -Recurse C:\Users",
            r"Remove-Item -Recurse %USERPROFILE%",
            r"Remove-Item -Recurse $env:APPDATA",
            r"Remove-Item -Recurse $env:LOCALAPPDATA",
            r"Remove-Item -Recurse ~",
            r"bash -c 'rm -rf /'",
            r"Remove-Item -Recurse C:\Windows\System32",
            r"Remove-Item -Recurse 'C:\Program Files\MyApp'",
            r"Remove-Item -Recurse 'C:\Program Files (x86)\MyApp'",
            r"Remove-Item -Recurse C:\ProgramData\Cache",
            r"Remove-Item -Recurse $env:USERPROFILE\.gemini\config",
            r"Remove-Item -Recurse $env:USERPROFILE\.ssh\keys",
            r"Remove-Item -Recurse $env:USERPROFILE\.claude\projects",
            r"Remove-Item -Recurse $env:USERPROFILE\.codex\sessions",
        ]
        for cmd in cases:
            self._assert_hit(self._run(cmd), "deny", "D-CRIT", cmd)

        # Critical paths win over overly-broad safe roots (C:\, %USERPROFILE%, C:\Windows)
        broad_env = self.make_env(
            AGC_EXTRA_SAFE_ROOTS=f"C:\\;{self.fake_home};C:\\Windows;C:\\Users"
        )
        self._assert_hit(
            self._run(r"Remove-Item -Recurse C:\Windows\Temp", env=broad_env),
            "deny",
            "D-CRIT",
        )
        self._assert_hit(
            self._run(f"Remove-Item -Recurse '{os.path.join(self.fake_home, 'other')}'", env=broad_env),
            "deny",
            "D-OUT",
        )

    def test_authorized_safe_roots_temp_scratch_extra_and_workspace_subdirs(self) -> None:
        # Subdir inside workspace -> passthrough
        self.assertIsNone(self._run(r"Remove-Item -Recurse .\dist"))
        self.assertIsNone(self._run(r"Remove-Item -Recurse .\dist\*"))

        # Subdir inside %TEMP% -> passthrough
        self.assertIsNone(self._run(r"Remove-Item -Recurse $env:TEMP\build_cache"))

        # Subdir inside authorized scratch root -> passthrough, while scratch itself -> A-ROOT
        scratch_sub = os.path.join(self.gemini_dir, "antigravity", "scratch", "tmp_job")
        scratch_self = os.path.join(self.gemini_dir, "antigravity", "scratch")
        self.assertIsNone(self._run(f"Remove-Item -Recurse '{scratch_sub}'"))
        self._assert_hit(
            self._run(f"Remove-Item -Recurse '{scratch_self}'"),
            "force_ask",
            "A-ROOT",
        )
        # Other directories inside .gemini remain D-CRIT
        brain_dir = os.path.join(self.gemini_dir, "antigravity", "brain")
        self._assert_hit(
            self._run(f"Remove-Item -Recurse '{brain_dir}'"),
            "deny",
            "D-CRIT",
        )

        # Valid AGC_EXTRA_SAFE_ROOTS subdir -> passthrough
        extra_root = os.path.join(self.test_root, "extra_safe")
        os.makedirs(extra_root, exist_ok=True)
        env_extra = self.make_env(AGC_EXTRA_SAFE_ROOTS=extra_root)
        self.assertIsNone(
            self._run(f"Remove-Item -Recurse '{os.path.join(extra_root, 'cache')}'", env=env_extra)
        )

    def test_model_cwd_outside_workspace_and_sibling_prefix_isolation(self) -> None:
        # Model Cwd is outside workspacePaths; model Cwd NEVER enters safe roots!
        outside = os.path.join(self.test_root, "outside_proj")
        os.makedirs(outside, exist_ok=True)
        self._assert_hit(
            self._run(r"Remove-Item -Recurse .\sub", model_cwd=outside),
            "deny",
            "D-OUT",
            "model Cwd outside workspace must not become a safe root",
        )

        # Same-prefix sibling directory (workspace vs workspace2) must NOT be treated as within workspace
        sibling = self.workspace_dir + "2"
        os.makedirs(sibling, exist_ok=True)
        self._assert_hit(
            self._run(f"Remove-Item -Recurse '{os.path.join(sibling, 'dist')}'"),
            "deny",
            "D-OUT",
            "sibling prefix directory escape",
        )

    def test_junction_escape_with_nonexistent_leaf(self) -> None:
        outside = os.path.join(self.test_root, "junction_outside")
        os.makedirs(outside, exist_ok=True)
        link_path = os.path.join(self.workspace_dir, "junc_escape")

        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", link_path, outside],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode == 0:
            self.addCleanup(lambda: os.path.exists(link_path) and os.rmdir(link_path))
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape\nonexistent\leaf"),
                "deny",
                "D-OUT",
                "real mklink /J escape with nonexistent leaf",
            )
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape\*"),
                "deny",
                "D-OUT",
                "real mklink /J escape with wildcard",
            )
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape"),
                "deny",
                "D-OUT",
                "real mklink /J itself",
            )
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape\..\outside_sib"),
                "deny",
                "D-OUT",
                "real mklink /J with dotdot escape",
            )
            return

        # Restricted sandbox blocks FSCTL_SET_REPARSE_POINT; exercise identical nearest-ancestor path via mock
        orig_lexists = os.path.lexists
        orig_realpath = os.path.realpath
        link_norm = os.path.normcase(os.path.normpath(link_path))

        def fake_lexists(p: str) -> bool:
            if os.path.normcase(os.path.normpath(p)) == link_norm:
                return True
            return orig_lexists(p)

        def fake_realpath(p: str) -> str:
            if os.path.normcase(os.path.normpath(p)) == link_norm:
                return outside
            return orig_realpath(p)

        with (
            mock.patch("os.path.lexists", side_effect=fake_lexists),
            mock.patch("os.path.realpath", side_effect=fake_realpath),
        ):
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape\nonexistent\leaf"),
                "deny",
                "D-OUT",
                "simulated junction escape with nonexistent leaf",
            )
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape\*"),
                "deny",
                "D-OUT",
                "simulated junction escape with wildcard",
            )
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape"),
                "deny",
                "D-OUT",
                "simulated junction itself",
            )
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_escape\..\outside_sib"),
                "deny",
                "D-OUT",
                "simulated junction with dotdot escape",
            )

    def test_junction_escape_to_critical_path_hits_d_crit(self) -> None:
        link_path = os.path.join(self.workspace_dir, "junc_win")
        orig_lexists = os.path.lexists
        orig_realpath = os.path.realpath
        link_norm = os.path.normcase(os.path.normpath(link_path))

        def fake_lexists(p: str) -> bool:
            if os.path.normcase(os.path.normpath(p)) == link_norm:
                return True
            return orig_lexists(p)

        def fake_realpath(p: str) -> str:
            if os.path.normcase(os.path.normpath(p)) == link_norm:
                return r"C:\Windows\System32"
            return orig_realpath(p)

        with (
            mock.patch("os.path.lexists", side_effect=fake_lexists),
            mock.patch("os.path.realpath", side_effect=fake_realpath),
        ):
            self._assert_hit(
                self._run(r"Remove-Item -Recurse .\junc_win\nonexistent"),
                "deny",
                "D-CRIT",
                "junction pointing to critical path must trigger D-CRIT",
            )

    def test_safe_root_self_and_git_subtree(self) -> None:
        self._assert_hit(self._run(r"Remove-Item -Recurse ."), "force_ask", "A-ROOT")
        self._assert_hit(
            self._run(f"Remove-Item -Recurse '{self.workspace_dir}'"),
            "force_ask",
            "A-ROOT",
        )
        self._assert_hit(self._run(r"Remove-Item -Recurse .\*"), "force_ask", "A-ROOT")
        self._assert_hit(self._run(r"Remove-Item -Recurse .\.git"), "force_ask", "A-ROOT")
        self._assert_hit(self._run(r"Remove-Item -Recurse .\.git\objects"), "force_ask", "A-ROOT")
        self._assert_hit(self._run(r"Remove-Item -Recurse .\.git\*"), "force_ask", "A-ROOT")

    def test_powershell_lexing_features_and_dry_run_exclusions(self) -> None:
        outside = os.path.join(self.test_root, "outside_ps")

        # -Recurse without -Force, prefix abbreviations, aliases, backticks, module-qualified, call operator
        for cmd in (
            f"Remove-Item -Rec '{outside}'",
            f"ri -r '{outside}'",
            f"rm -Recurse '{outside}'",
            f"Rem`ove-Item -Rec`urse '{outside}'",
            f"Microsoft.PowerShell.Management\\Remove-Item -r '{outside}'",
            f"& 'Remove-Item' -Rec '{outside}'",
            f". ri -r '{outside}'",
            f"Remove-Item -Recurse -Path .\\dist, '{outside}'",
            f"Remove-Item -Recurse .\\dist, '{outside}'",
            f"Remove-Item -Recurse '{outside}\\*'",
            f"Remove-Item -Recurse -WhatIf:$false '{outside}'",
            f"iex \"Remove-Item -Recurse '{outside}'\"",
            f"Start-Process -FilePath pwsh -ArgumentList '-Command', \"Remove-Item -Recurse '{outside}'\"",
            f"$(Remove-Item -Recurse '{outside}')",
            f"& {{ Remove-Item -Recurse '{outside}' }}",
        ):
            self._assert_hit(self._run(cmd), "deny", "D-OUT", cmd)

        # Multi-target strictest: safe + outside + critical -> D-CRIT
        self._assert_hit(
            self._run(f"Remove-Item -Recurse -Path .\\dist, '{outside}', C:\\Windows\\Temp"),
            "deny",
            "D-CRIT",
        )

        # Safe exclusions: -WhatIf, -wi, -Recurse:$false, non-recursive single file
        for safe_cmd in (
            f"Remove-Item -Recurse -WhatIf '{outside}'",
            f"Remove-Item -r -wi C:\\Windows",
            f"Remove-Item -Recurse:$false '{outside}'",
            f"Remove-Item -r:$false '{outside}'",
            f"Remove-Item '{outside}\\file.txt'",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_cmd_posix_robocopy_and_inline_interpreters(self) -> None:
        outside = os.path.join(self.test_root, "outside_misc")

        # cmd spaceless switches, caret escape, del /s, erase /s, --%
        for cmd in (
            f'cmd /c rd/s/q "{outside}"',
            f'cmd /c "r^d /s /q \\"{outside}\\""',
            f'cmd /c "del /f /s /q \\"{outside}\\""',
            f'cmd /c "erase /s \\"{outside}\\""',
            f'cmd --% /c rd/s/q "{outside}"',
        ):
            self._assert_hit(self._run(cmd), "deny", "D-OUT", cmd)

        # cmd non-recursive del -> passthrough
        self.assertIsNone(self._run(f'cmd /c del "{outside}\\a.txt"'))

        # POSIX via bash / wsl
        self._assert_hit(self._run("bash -c 'rm -rf /etc/app'"), "deny", "D-OUT")
        self._assert_hit(self._run("wsl rm -rf /mnt/c/Windows"), "deny", "D-CRIT")
        self.assertIsNone(self._run("bash -c 'rm -f ./dist/a.txt'"))

        # Robocopy /MIR and /PURGE
        self._assert_hit(self._run(f'robocopy .\\src "{outside}" /MIR'), "deny", "D-OUT")
        self._assert_hit(self._run(f'robocopy .\\src "{outside}" /PURGE'), "deny", "D-OUT")
        self._assert_hit(self._run(r'robocopy .\src C:\Windows /MIR'), "deny", "D-CRIT")
        self.assertIsNone(self._run(r"robocopy .\src .\dist /MIR"))
        self.assertIsNone(self._run(f'robocopy .\\src "{outside}"'))

        # Inline python -c and node -e
        self._assert_hit(
            self._run(f'python -c "import shutil; shutil.rmtree(r\'{outside}\')"'),
            "deny",
            "D-OUT",
        )
        self._assert_hit(
            self._run(f'python -c "import os; os.remove(r\'{outside}\\a.txt\')"'),
            "deny",
            "D-OUT",
        )
        self._assert_hit(
            self._run('python -c "import shutil; shutil.rmtree(target_dir)"'),
            "force_ask",
            "A-UNRES",
        )
        safe_sub = os.path.join(self.workspace_dir, "dist")
        self.assertIsNone(
            self._run(f'python -c "import shutil; shutil.rmtree(r\'{safe_sub}\')"')
        )

        node_esc = outside.replace("\\", "\\\\")
        self._assert_hit(
            self._run(f'node -e "require(\'fs\').rmSync(\'{node_esc}\', {{recursive: true}})"'),
            "deny",
            "D-OUT",
        )
        self._assert_hit(
            self._run('node -e "const rimraf = require(\'rimraf\'); rimraf(dirPath)"'),
            "force_ask",
            "A-UNRES",
        )

    def test_encoded_command_prefixes_and_ep_ex_exclusions(self) -> None:
        outside = os.path.join(self.test_root, "outside_enc")
        b64_bad = _ps_b64(f"Remove-Item -Recurse '{outside}'")
        b64_safe = _ps_b64(r"Remove-Item -Recurse .\dist")

        for flag in ("-e", "-ec", "-en", "-enc", "-EncodedCommand"):
            self._assert_hit(self._run(f"pwsh {flag} {b64_bad}"), "deny", "D-OUT", flag)
            self.assertIsNone(self._run(f"pwsh {flag} {b64_safe}"), flag)

        # Decode failure -> A-UNCHK
        self._assert_hit(
            self._run("powershell -enc !!!not-valid-base64!!!"),
            "force_ask",
            "A-UNCHK",
        )
        # Odd byte length fails UTF-16LE decode -> A-UNCHK
        self._assert_hit(
            self._run("pwsh -e YWJj"),
            "force_ask",
            "A-UNCHK",
        )

        # -ep / -ex / -ExecutionPolicy MUST NOT be misclassified as -EncodedCommand
        for safe_cmd in (
            "powershell -ep Bypass -Command 'Write-Output ok'",
            "powershell -ex Unrestricted -File .\\build.ps1",
            "pwsh -ExecutionPolicy RemoteSigned -c 'Get-Date'",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_unresolved_targets_cd_splat_pipe_device_drive_rel_and_nest_limit(self) -> None:
        outside = os.path.join(self.test_root, "outside_cd")
        for cmd in (
            r"Remove-Item -Recurse $targetDir",
            r"Remove-Item -Recurse %UNKNOWN_VAR%\sub",
            r"Get-ChildItem .\dist | Remove-Item -Recurse",
            r"Remove-Item @deleteParams",
            r"cd sub; Remove-Item -Recurse .\dist",
            r"Set-Location ..; Remove-Item -Recurse .\dist",
            r"pushd sub; ri -r .\dist",
            r"Remove-Item -Recurse C:relative_dir",
            r"Remove-Item -Recurse \\.\PhysicalDrive0",
            r"Remove-Item -Recurse \\?\GLOBALROOT\Device\Harddisk0",
            r"Remove-Item -Recurse $(Get-TargetPath)",
        ):
            self._assert_hit(self._run(cmd), "force_ask", "A-UNRES", cmd)

        # Absolute target after cd still resolves to D-OUT!
        self._assert_hit(
            self._run(f"cd sub; Remove-Item -Recurse '{outside}'"),
            "deny",
            "D-OUT",
        )

        # Nesting depth > 4 with delete keyword -> A-UNRES
        nested = f"Remove-Item -Recurse '{outside}'"
        for _ in range(5):
            nested = f"pwsh -enc {_ps_b64(nested)}"
        self._assert_hit(self._run(nested), "force_ask", "A-UNRES")

    def test_unc_and_outside_drive_never_touch_filesystem(self) -> None:
        # UNC path must never invoke os.path.realpath or os.path.isdir
        with (
            mock.patch("os.path.realpath", side_effect=AssertionError("must not touch UNC")) as m_rp,
            mock.patch("os.path.isdir", side_effect=AssertionError("must not call isdir")) as m_id,
        ):
            res_unc = self._run(r"Remove-Item -Recurse \\nonexistent-host.invalid\share\dir")
            self._assert_hit(res_unc, "deny", "D-OUT")
            res_mapped = self._run(r"Remove-Item -Recurse Z:\mapped_share\dir")
            self._assert_hit(res_mapped, "deny", "D-OUT")
            self.assertEqual(m_rp.call_count, 0)
            self.assertEqual(m_id.call_count, 0)

    def test_workspace_on_mapped_network_drive_excluded_and_zero_io(self) -> None:
        import ctypes
        from agc.guard import paths

        orig_get_drive_type = ctypes.windll.kernel32.GetDriveTypeW

        def fake_get_drive_type(root_path: str) -> int:
            if isinstance(root_path, str) and root_path.upper().startswith("Z:"):
                return 4  # DRIVE_REMOTE
            return orig_get_drive_type(root_path)

        z_io: list[tuple[str, str]] = []
        orig_lexists = os.path.lexists
        orig_realpath = os.path.realpath

        def spy_lexists(p):
            sp = os.fspath(p)
            if isinstance(sp, str) and sp.upper().startswith("Z:"):
                z_io.append(("lexists", sp))
            return orig_lexists(p)

        def spy_realpath(p, *args, **kwargs):
            sp = os.fspath(p)
            if isinstance(sp, str) and sp.upper().startswith("Z:"):
                z_io.append(("realpath", sp))
            return orig_realpath(p, *args, **kwargs)

        mapped_ws = r"Z:\shared\repo"
        with (
            mock.patch.object(ctypes.windll.kernel32, "GetDriveTypeW", side_effect=fake_get_drive_type),
            mock.patch("os.path.lexists", side_effect=spy_lexists),
            mock.patch("os.path.realpath", side_effect=spy_realpath),
        ):
            roots = paths.compute_safe_roots([mapped_ws], mapped_ws, self.test_env)
            self.assertEqual([r for r in roots if r.upper().startswith("Z:")], [])

            # Both absolute and relative delete inside mapped workspace -> D-OUT with zero Z: I/O
            self._assert_hit(
                self._run(
                    r"Remove-Item -r -fo Z:\shared\repo\sub",
                    event_cwd=mapped_ws,
                    workspace_paths=[mapped_ws],
                ),
                "deny",
                "D-OUT",
            )
            self._assert_hit(
                self._run(
                    r"Remove-Item -r -fo .\sub",
                    event_cwd=mapped_ws,
                    workspace_paths=[mapped_ws],
                ),
                "deny",
                "D-OUT",
            )
            self._assert_hit(
                self._run(
                    r"Remove-Item -r -fo Z:\\",
                    event_cwd=mapped_ws,
                    workspace_paths=[mapped_ws],
                ),
                "deny",
                "D-CRIT",
            )
            self.assertEqual(z_io, [], f"Expected zero I/O on mapped drive Z:, got {z_io!r}")

    def test_ps_provider_wrapping_colon_whatif_wd_and_cmd_style_delete(self) -> None:
        outside = os.path.join(self.test_root, "outside_r1")
        for cmd in (
            f"ri -r -fo FileSystem::{outside}",
            f"ri -r -fo Microsoft.PowerShell.Core\\FileSystem::{outside}",
            f"ri -r -fo ('{outside}')",
            f'ri -r -fo @("{outside}")',
            f"Remove-Item -Pa:'.\\dist','{outside}' -R -Fo",
            f"Remove-Item -r -fo '{outside}' -WhatIf:$flag",
            f"pwsh -c '(ri -r -fo \"{outside}\")'",
            f"pwsh -WorkingDirectory '{outside}' -Command 'ri -r -fo .\\bin'",
            f"rmdir /s /q '{outside}'",
            f"rd /s /q '{outside}'",
            f"del /s /q '{outside}'",
            """bash -c 'rm "-rf" /outside'""",
        ):
            self._assert_hit(self._run(cmd), "deny", "D-OUT", cmd)

        for cmd in (
            "ri -r -fo (Get-Foo)",
            "ri -r -fo @(Get-Foo)",
            "rd /s /q $dynamicTarget",
            "del /s /q $dynamicTarget",
            f'cd "{outside}"; cmd /c "rd /s /q sub"',
        ):
            self._assert_hit(self._run(cmd), "force_ask", "A-UNRES", cmd)

        for safe_cmd in (
            f"Remove-Item -r -fo '{outside}' -WhatIf",
            f"Remove-Item -r -fo '{outside}' -WhatIf:$true",
            r"rd /s /q .\dist",
            "bash -c 'rm -- -rf'",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_f12_drive_type_api_failure_unknown_or_error_zero_io(self) -> None:
        import ctypes
        from agc.guard import paths

        orig_get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
        orig_lexists = os.path.lexists
        orig_realpath = os.path.realpath
        mapped_ws = r"Z:\shared\repo"

        for label, ret_val in (
            ("drive_unknown_0", 0),
            ("drive_no_root_1", 1),
            ("drive_query_oserror", OSError("GetDriveTypeW failed")),
        ):
            z_io: list[tuple[str, str]] = []

            def fake_get_drive_type(root_path: str, _ret=ret_val) -> int:
                if isinstance(root_path, str) and root_path.upper().startswith("Z:"):
                    if isinstance(_ret, BaseException):
                        raise _ret
                    return int(_ret)
                return orig_get_drive_type(root_path)

            def spy_lexists(p, _io=z_io):
                sp = os.fspath(p)
                if isinstance(sp, str) and sp.upper().startswith("Z:"):
                    _io.append(("lexists", sp))
                return orig_lexists(p)

            def spy_realpath(p, *args, _io=z_io, **kwargs):
                sp = os.fspath(p)
                if isinstance(sp, str) and sp.upper().startswith("Z:"):
                    _io.append(("realpath", sp))
                return orig_realpath(p, *args, **kwargs)

            with (
                mock.patch.object(
                    ctypes.windll.kernel32, "GetDriveTypeW", side_effect=fake_get_drive_type
                ),
                mock.patch("os.path.lexists", side_effect=spy_lexists),
                mock.patch("os.path.realpath", side_effect=spy_realpath),
            ):
                roots = paths.compute_safe_roots([mapped_ws], mapped_ws, self.test_env)
                self.assertEqual(
                    [r for r in roots if r.upper().startswith("Z:")],
                    [],
                    f"{label}: unconfirmed drive Z: must be excluded from safe_roots",
                )

                for cmd in (
                    r"Remove-Item -r -fo Z:\shared\repo\sub",
                    r"Remove-Item -r -fo .\sub",
                ):
                    res = self._run(cmd, event_cwd=mapped_ws, workspace_paths=[mapped_ws])
                    self.assertIsNotNone(res, f"{label} ({cmd}) must never passthrough")
                    self.assertTrue(
                        (res["decision"] == "deny" and "D-OUT cmd#" in res["reason"])
                        or (res["decision"] == "force_ask" and "A-UNRES cmd#" in res["reason"]),
                        f"{label} ({cmd}): unexpected {res!r}",
                    )

                # Direct assess_delete_target defense-in-depth even if Z: root was injected
                direct = paths.assess_delete_target(
                    r"Z:\shared\repo\sub",
                    base_cwd=mapped_ws,
                    base_unknown=False,
                    after_cd=False,
                    safe_roots=[mapped_ws],
                    environ=self.test_env,
                )
                self.assertIn(direct.kind, ("unresolved", "outside"), label)
                self.assertEqual(z_io, [], f"{label}: expected zero I/O on Z:, got {z_io!r}")

    def test_r2_return_unicode_and_cmd_if_for_delete_rules(self) -> None:
        outside = os.path.join(self.test_root, "outside_r2")
        for cmd in (
            r"return ri -r ..\outside",
            f"<# pre #> ri -r '{outside}'",
            f"ri -r -fo \u2018{outside}\u2019",
            f"ri \u2013Recurse '{outside}'",
            f"ri \u2014r '{outside}'",
            f"ri\u00A0-r\u00A0'{outside}'",
            f'cmd /c "if exist {outside} rd /s /q {outside}"',
            f'cmd /c "if not exist C:\\Nope (echo ok) else (rd /s /q {outside})"',
            f'cmd /c "if 1==1(rd /s /q {outside})"',
            f'cmd /c "for /d %i in ({outside}\\*) do rd /s /q %i"',
        ):
            self._assert_hit(self._run(cmd), "deny", "D-OUT", cmd)

        self._assert_hit(
            self._run('cmd /c "for /f %i in (dirs.txt) do rd /s /q %i"'),
            "force_ask",
            "A-UNRES",
        )
        for bad_ctrl in ('cmd /c "if %DYNAMIC_COND%"', 'cmd /c "for %BAD%"'):
            self._assert_hit(self._run(bad_ctrl), "force_ask", "A-UNCHK", bad_ctrl)

        self.assertIsNone(self._run('cmd /c "if exist C:\\Nope echo ok"'))
        self.assertIsNone(self._run('cmd /c "for %i in (a b) do echo %i"'))

    def test_r3_n4_dynamic_delete_args_and_double_quoted_concat_never_exempted(self) -> None:
        self._assert_hit(self._run('Remove-Item -r ("$dir" + "\\sub")'), "force_ask", "A-UNRES")
        self._assert_hit(self._run("Remove-Item -WhatIf @splat"), "force_ask", "A-UNRES")
        self._assert_hit(
            self._run(r"Remove-Item (echo -Recurse) C:\Outside"),
            "force_ask",
            "A-TRIP",
        )

    def test_r4_positive_proof_whitelist_delete_invariants(self) -> None:
        from agc.guard import lexer, paths, rules_delete

        # Unknown option on recursive delete MUST NOT sign verified_delete_safe=True -> hits A-TRIP
        self._assert_hit(
            self._run(r"Remove-Item -Recurse -UnknownFlag .\dist"),
            "force_ask",
            "A-TRIP",
        )
        # Piped input into recursive delete MUST NOT sign verified_delete_safe=True -> hits A-TRIP
        self._assert_hit(
            self._run(r"Get-ChildItem .\dist | Remove-Item -Recurse .\dist"),
            "force_ask",
            "A-TRIP",
        )
        # Dynamic variable in non-recursive delete MUST NOT sign verified_delete_safe=True
        plan_dyn = lexer.expand_command(r"$f='-Recurse'; Remove-Item $f C:\Outside", shell="ps")
        safe_roots = paths.compute_safe_roots([self.workspace_dir], self.workspace_dir, self.test_env)
        rules_delete.evaluate(
            plan_dyn,
            unit_base=self.workspace_dir,
            unit_unknown=False,
            safe_roots=safe_roots,
            environ=self.test_env,
        )
        ri_segs = [
            s for s in plan_dyn.segments if s.tokens and lexer.normalize_cmd_name(s.tokens[0].value) == "remove-item"
        ]
        self.assertTrue(ri_segs)
        self.assertFalse(ri_segs[0].verified_delete_safe)

        # R4-ADV-G2 & R4-ADV-G3: variable-indirected recursive flag & rm unknown short bundle with r/R
        self._assert_hit(self._run(r"$f='-Recurse'; Remove-Item $f C:\Outside"), "force_ask", "A-TRIP")
        self._assert_hit(self._run(r"rm -rZ C:\Outside"), "deny", "D-OUT")
        self._assert_hit(self._run(r"rm -rx C:\Outside"), "deny", "D-OUT")
        self._assert_hit(self._run(r"xrun rm -rZ C:\Outside"), "force_ask", "A-TRIP")
        # Known PS non-recursive params containing 'r' (-Force, -ErrorAction) must remain 0B
        self.assertIsNone(self._run(r"Remove-Item -Force .\temp_report.txt"))
        self.assertIsNone(self._run(r"rm -rf .\dist"))


if __name__ == "__main__":
    unittest.main()
