"""Tests for PowerShell scripts under both pwsh (7.x) and powershell (5.1)."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import unittest

from agc.compact import state as state_mod, store
from tests._helpers import IsolatedTestCase, REPO_ROOT

SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
PS_SCRIPTS = (
    "Register-AgcIdleTask.ps1",
    "Unregister-AgcIdleTask.ps1",
    "Get-AgcStatus.ps1",
    "Set-AgcChannel.ps1",
)
FORBIDDEN_G7_RE = re.compile(
    r"fcntl|systemd|launchd|caveman|session-start|t3 thread|/usr/bin|\.local/bin|immutable=1"
)


def _available_shells() -> list[str]:
    shells: list[str] = []
    for sh in ("pwsh", "powershell"):
        if shutil.which(sh):
            shells.append(sh)
    return shells


class TestPowerShellScripts(IsolatedTestCase):
    def _run_ps(
        self,
        shell: str,
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float = 20.0,
    ) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [shell, "-NoProfile", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=REPO_ROOT,
            env=dict(self.test_env) if env is None else dict(env),
            timeout=timeout,
            check=False,
        )
        return subprocess.CompletedProcess(
            args=proc.args,
            returncode=proc.returncode,
            stdout=proc.stdout.decode("utf-8", "replace"),
            stderr=proc.stderr.decode("utf-8", "replace"),
        )

    def test_scripts_exist_pure_ascii_and_no_forbidden_strings(self) -> None:
        for name in PS_SCRIPTS:
            path = os.path.join(SCRIPTS_DIR, name)
            self.assertTrue(os.path.isfile(path), f"Missing script: {path}")
            with open(path, "rb") as f:
                raw = f.read()
            non_ascii = [b for b in raw if b > 127]
            self.assertEqual(non_ascii, [], f"Non-ASCII bytes found in {name}")
            text = raw.decode("ascii")
            self.assertIsNone(FORBIDDEN_G7_RE.search(text), f"Forbidden G7 token in {name}")

    def test_ast_parse_pwsh_and_powershell51(self) -> None:
        shells = _available_shells()
        self.assertIn("pwsh", shells)
        self.assertIn("powershell", shells)
        cmd = (
            "foreach($f in Get-ChildItem scripts\\*.ps1){"
            "$e=$null;"
            "[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$e);"
            "if($e){throw ($f.Name + ': ' + ($e | Out-String))}"
            "};'AST_OK'"
        )
        for sh in shells:
            res = self._run_ps(sh, ["-Command", cmd])
            self.assertEqual(res.returncode, 0, f"{sh} AST failed: {res.stderr}\n{res.stdout}")
            self.assertIn("AST_OK", res.stdout)

    def test_register_and_unregister_dry_run_both_shells(self) -> None:
        for sh in _available_shells():
            reg_script = os.path.join(SCRIPTS_DIR, "Register-AgcIdleTask.ps1")
            res = self._run_ps(sh, ["-File", reg_script, "-DryRun", "-IntervalMinutes", "7"])
            self.assertEqual(res.returncode, 0, f"{sh} Register -DryRun failed: {res.stderr}")
            plan = json.loads(res.stdout)
            self.assertEqual(plan["action"], "register")
            self.assertTrue(plan["dryRun"])
            self.assertEqual(plan["taskPath"], "\\")
            self.assertEqual(plan["taskName"], "agy-guard-compact-IdleScan")
            self.assertTrue(plan["description"].startswith("agy-guard-compact:v1:"))
            self.assertEqual(plan["intervalMinutes"], 7)
            self.assertTrue(plan["repetitionIndefinite"])
            self.assertEqual(plan["multipleInstances"], "IgnoreNew")
            self.assertEqual(plan["executionTimeLimitMinutes"], 10)
            self.assertEqual(plan["logonType"], "Interactive")
            self.assertEqual(plan["runLevel"], "Limited")
            self.assertFalse(plan["registered"])
            self.assertNotIn("windowsapps", plan["execute"].lower())

            unreg_script = os.path.join(SCRIPTS_DIR, "Unregister-AgcIdleTask.ps1")
            res_u = self._run_ps(sh, ["-File", unreg_script, "-DryRun"])
            self.assertEqual(res_u.returncode, 0, f"{sh} Unregister -DryRun failed: {res_u.stderr}")
            uplan = json.loads(res_u.stdout)
            self.assertEqual(uplan["action"], "unregister")
            self.assertTrue(uplan["dryRun"])
            self.assertFalse(uplan["deleted"])

    def test_chinese_and_space_plugin_root_and_windowsapps_rejection(self) -> None:
        cn_root = os.path.join(self.temp_dir, "\u6d4b\u8bd5 \u76ee\u5f55", "my plugin")
        os.makedirs(cn_root, exist_ok=True)
        reg_script = os.path.join(SCRIPTS_DIR, "Register-AgcIdleTask.ps1")

        # Write a small .ps1 harness in temp_dir (UTF-8 with BOM so PS 5.1 parses Chinese literals cleanly)
        harness = os.path.join(self.temp_dir, "run_cn_dryrun.ps1")
        with open(harness, "w", encoding="utf-8-sig", newline="\r\n") as f:
            f.write(f'& "{reg_script}" -DryRun -PluginRoot "{cn_root}"\n')

        for sh in _available_shells():
            res = self._run_ps(sh, ["-File", harness])
            self.assertEqual(res.returncode, 0, f"{sh} Chinese path DryRun failed: {res.stderr}")
            plan = json.loads(res.stdout)
            expected_scan = os.path.join(cn_root, "bin", "agc-idle-scan.py")
            self.assertEqual(plan["pluginRoot"], cn_root)
            self.assertEqual(plan["arguments"], f'-I -B "{expected_scan}"')
            self.assertEqual(plan["description"], f"agy-guard-compact:v1:{cn_root}")

            # Reject WindowsApps stub path
            res_stub = self._run_ps(
                sh,
                [
                    "-File",
                    reg_script,
                    "-DryRun",
                    "-PythonwPath",
                    r"C:\Users\Fake\AppData\Local\Microsoft\WindowsApps\pythonw.exe",
                ],
            )
            self.assertNotEqual(res_stub.returncode, 0)

    def test_mock_impl_foreign_task_refusal_owned_task_and_whatif(self) -> None:
        reg_script = os.path.join(SCRIPTS_DIR, "Register-AgcIdleTask.ps1")
        unreg_script = os.path.join(SCRIPTS_DIR, "Unregister-AgcIdleTask.ps1")

        # 0. P1 fail-closed guard: under AGC_TEST_MODE=1 without -DryRun, omitting or providing
        #    incomplete -ImplOverrides MUST immediately throw non-zero without touching Task Scheduler.
        partial_reg_only_get = (
            f"$ov = @{{ GetScheduledTask = {{ param($p,$n,$d) $null }} }}; "
            f"& '{reg_script}' -PluginRoot '{REPO_ROOT}' -ImplOverrides $ov"
        )
        partial_reg_only_reg = (
            f"$ov = @{{ RegisterScheduledTask = {{ param($p,$n,$ac,$tr,$se,$pr,$de) $null }} }}; "
            f"& '{reg_script}' -PluginRoot '{REPO_ROOT}' -ImplOverrides $ov"
        )
        partial_unreg_only_get = (
            f"$ov = @{{ GetScheduledTask = {{ param($p,$n,$d) $null }} }}; "
            f"& '{unreg_script}' -ImplOverrides $ov"
        )
        partial_unreg_only_unreg = (
            f"$ov = @{{ UnregisterScheduledTask = {{ param($p,$n) $null }} }}; "
            f"& '{unreg_script}' -ImplOverrides $ov"
        )

        # 1. Foreign same-name task -> MUST refuse with non-zero exit (2) and never mutate
        #    (explicit -ImplOverrides parameter, never implicit dot-source)
        foreign_reg_ps = (
            f"$ov = @{{ "
            f"GetScheduledTask = {{ param($p,$n,$d) [PSCustomObject]@{{ TaskPath=$p; TaskName=$n; Description='Foreign Vendor Task' }} }}; "
            f"NewScheduledTaskAction = {{ throw 'MUST_NOT_REGISTER' }}; "
            f"NewScheduledTaskTrigger = {{ throw 'MUST_NOT_REGISTER' }}; "
            f"NewScheduledTaskSettingsSet = {{ throw 'MUST_NOT_REGISTER' }}; "
            f"NewScheduledTaskPrincipal = {{ throw 'MUST_NOT_REGISTER' }}; "
            f"RegisterScheduledTask = {{ throw 'MUST_NOT_REGISTER' }} "
            f"}}; "
            f"& '{reg_script}' -PluginRoot '{REPO_ROOT}' -ImplOverrides $ov"
        )
        foreign_unreg_ps = (
            f"$ov = @{{ "
            f"GetScheduledTask = {{ param($p,$n,$d) [PSCustomObject]@{{ TaskPath=$p; TaskName=$n; Description='Foreign Vendor Task' }} }}; "
            f"UnregisterScheduledTask = {{ throw 'MUST_NOT_UNREGISTER' }} "
            f"}}; "
            f"& '{unreg_script}' -ImplOverrides $ov"
        )

        # 2. Owned task -> Register re-registers via mock; Unregister deletes via mock
        owned_reg_ps = (
            f"$ov = @{{ "
            f"GetScheduledTask = {{ param($p,$n,$d) [PSCustomObject]@{{ TaskPath=$p; TaskName=$n; Description='agy-guard-compact:v1:{REPO_ROOT}' }} }}; "
            f"NewScheduledTaskAction = {{ param($e,$a,$w) @{{e=$e;a=$a;w=$w}} }}; "
            f"NewScheduledTaskTrigger = {{ param($m) @{{m=$m}} }}; "
            f"NewScheduledTaskSettingsSet = {{ @{{s=1}} }}; "
            f"NewScheduledTaskPrincipal = {{ param($u) @{{u=$u}} }}; "
            f"RegisterScheduledTask = {{ param($p,$n,$ac,$tr,$se,$pr,$de) $null }} "
            f"}}; "
            f"& '{reg_script}' -PluginRoot '{REPO_ROOT}' -ImplOverrides $ov"
        )
        owned_unreg_ps = (
            f"$ov = @{{ "
            f"GetScheduledTask = {{ param($p,$n,$d) [PSCustomObject]@{{ TaskPath=$p; TaskName=$n; Description='agy-guard-compact:v1:{REPO_ROOT}' }} }}; "
            f"UnregisterScheduledTask = {{ param($p,$n) $null }} "
            f"}}; "
            f"& '{unreg_script}' -ImplOverrides $ov"
        )

        # 3. -WhatIf on Register -> zero calls to RegisterScheduledTask
        whatif_reg_ps = (
            f"$ov = @{{ "
            f"GetScheduledTask = {{ param($p,$n,$d) $null }}; "
            f"NewScheduledTaskAction = {{ throw 'MUST_NOT_REGISTER_WHATIF' }}; "
            f"NewScheduledTaskTrigger = {{ throw 'MUST_NOT_REGISTER_WHATIF' }}; "
            f"NewScheduledTaskSettingsSet = {{ throw 'MUST_NOT_REGISTER_WHATIF' }}; "
            f"NewScheduledTaskPrincipal = {{ throw 'MUST_NOT_REGISTER_WHATIF' }}; "
            f"RegisterScheduledTask = {{ throw 'MUST_NOT_REGISTER_WHATIF' }} "
            f"}}; "
            f"& '{reg_script}' -PluginRoot '{REPO_ROOT}' -ImplOverrides $ov -WhatIf"
        )

        for sh in _available_shells():
            # Fail-closed when omitting both -DryRun and -ImplOverrides under AGC_TEST_MODE=1
            for label, script_path in (
                ("register_no_overrides", reg_script),
                ("unregister_no_overrides", unreg_script),
            ):
                r_fc = self._run_ps(sh, ["-File", script_path])
                self.assertNotEqual(
                    r_fc.returncode,
                    0,
                    f"{sh} {label}: must fail-closed under AGC_TEST_MODE=1 without -DryRun/-ImplOverrides",
                )
                self.assertIn("AGC_TEST_MODE", r_fc.stdout + "\n" + r_fc.stderr)
                self.assertNotIn('"registered": true', r_fc.stdout.lower())
                self.assertNotIn('"deleted": true', r_fc.stdout.lower())

            # Fail-closed when -ImplOverrides is incomplete under AGC_TEST_MODE=1
            for label, cmd in (
                ("register_missing_register_mock", partial_reg_only_get),
                ("register_missing_get_mock", partial_reg_only_reg),
                ("unregister_missing_unregister_mock", partial_unreg_only_get),
                ("unregister_missing_get_mock", partial_unreg_only_unreg),
            ):
                r_part = self._run_ps(sh, ["-Command", cmd])
                self.assertNotEqual(
                    r_part.returncode,
                    0,
                    f"{sh} {label}: incomplete -ImplOverrides must fail-closed under AGC_TEST_MODE=1",
                )
                self.assertIn("AGC_TEST_MODE", r_part.stdout + "\n" + r_part.stderr)

            r_for_reg = self._run_ps(sh, ["-Command", foreign_reg_ps])
            self.assertNotEqual(r_for_reg.returncode, 0, f"{sh} did not refuse foreign task overwrite")

            r_for_unreg = self._run_ps(sh, ["-Command", foreign_unreg_ps])
            self.assertNotEqual(r_for_unreg.returncode, 0, f"{sh} did not refuse foreign task delete")

            r_own_reg = self._run_ps(sh, ["-Command", owned_reg_ps])
            self.assertEqual(r_own_reg.returncode, 0, f"{sh} owned register failed: {r_own_reg.stderr}")
            self.assertTrue(json.loads(r_own_reg.stdout)["registered"])

            r_own_unreg = self._run_ps(sh, ["-Command", owned_unreg_ps])
            self.assertEqual(r_own_unreg.returncode, 0, f"{sh} owned unregister failed: {r_own_unreg.stderr}")
            self.assertTrue(json.loads(r_own_unreg.stdout)["deleted"])

            r_whatif = self._run_ps(sh, ["-Command", whatif_reg_ps])
            self.assertEqual(r_whatif.returncode, 0, f"{sh} Register -WhatIf failed: {r_whatif.stderr}")
            self.assertIn("What if:", r_whatif.stdout)
            self.assertNotIn("MUST_NOT_REGISTER_WHATIF", r_whatif.stderr)

    def test_get_status_readonly_and_set_channel_whatif_and_write(self) -> None:
        self.write_agy_stub("print('1.5.30')\n", name="ps_agy")
        status_script = os.path.join(SCRIPTS_DIR, "Get-AgcStatus.ps1")
        set_script = os.path.join(SCRIPTS_DIR, "Set-AgcChannel.ps1")

        # Get-AgcStatus.ps1 MUST fail-closed under AGC_TEST_MODE=1 without -ImplOverrides GetScheduledTask stub,
        # and with an explicit GetScheduledTask stub MUST be strictly read-only (does not create nonexistent state_dir).
        ro_state = os.path.join(self.temp_dir, "ps_ro_state")
        ro_env = self.make_env(AGC_STATE_DIR=ro_state)
        status_with_stub_cmd = (
            f"$ov = @{{ GetScheduledTask = {{ param($p,$n) $null }} }}; "
            f"& '{status_script}' -Json -PythonPath '{sys.executable}' -ImplOverrides $ov"
        )
        status_bad_stub_cmd = (
            f"& '{status_script}' -Json -PythonPath '{sys.executable}' "
            "-ImplOverrides @{ GetScheduledTask = 'not_a_scriptblock' }"
        )
        for sh in _available_shells():
            # Fail-closed when omitting -ImplOverrides under AGC_TEST_MODE=1
            r_no_stub = self._run_ps(
                sh,
                ["-File", status_script, "-Json", "-PythonPath", sys.executable],
                env=ro_env,
            )
            self.assertNotEqual(
                r_no_stub.returncode,
                0,
                f"{sh} Get-AgcStatus without -ImplOverrides must fail-closed under AGC_TEST_MODE=1",
            )
            self.assertIn("AGC_TEST_MODE", r_no_stub.stdout + "\n" + r_no_stub.stderr)

            # Fail-closed when GetScheduledTask override is not a scriptblock
            r_bad_stub = self._run_ps(sh, ["-Command", status_bad_stub_cmd], env=ro_env)
            self.assertNotEqual(
                r_bad_stub.returncode,
                0,
                f"{sh} Get-AgcStatus with non-scriptblock override must fail-closed under AGC_TEST_MODE=1",
            )
            self.assertIn("AGC_TEST_MODE", r_bad_stub.stdout + "\n" + r_bad_stub.stderr)

            # Explicit GetScheduledTask stub succeeds read-only without creating state_dir
            r_st = self._run_ps(sh, ["-Command", status_with_stub_cmd], env=ro_env)
            self.assertEqual(r_st.returncode, 0, f"{sh} Get-AgcStatus failed: {r_st.stderr}")
            rep = json.loads(r_st.stdout)
            self.assertTrue(rep["readOnly"])
            self.assertEqual(rep["adminStatus"]["agyVersion"], "1.5.30")
            self.assertFalse(os.path.exists(ro_state))

        # Prepare M1 transcript for Set-AgcChannel.ps1 (one-time baseline flow required by #6)
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        tx = store.transcript_path_for(store_root, "cid-ps-m1")
        os.makedirs(os.path.dirname(tx), exist_ok=True)
        with open(tx, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "hi"}) + "\n")
            f.write(json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"}) + "\n")

        ch_path = state_mod.channels_file_path(self.test_env)

        # Without a recorded baseline, -Enable MUST be rejected even if a historical CHECKPOINT exists
        tx_nobase = store.transcript_path_for(store_root, "cid-ps-nobase")
        os.makedirs(os.path.dirname(tx_nobase), exist_ok=True)
        with open(tx_nobase, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "hi"}) + "\n")
            f.write(json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"}) + "\n")
            f.write(json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "/compact"}) + "\n")
            f.write(json.dumps({"step_index": 3, "type": "CHECKPOINT", "status": "DONE"}) + "\n")
        r_no_base = self._run_ps(
            "pwsh",
            [
                "-File",
                set_script,
                "-Enable",
                "-AppDir",
                "antigravity-cli",
                "-VerifiedConversation",
                "cid-ps-nobase",
                "-PythonPath",
                sys.executable,
            ],
        )
        self.assertNotEqual(r_no_base.returncode, 0, f"Expected failure without baseline: {r_no_base.stdout}")
        self.assertFalse(os.path.exists(ch_path))

        # -WhatIf on -RecordBaseline MUST NOT write channels.json
        for sh in _available_shells():
            r_wi_base = self._run_ps(
                sh,
                [
                    "-File",
                    set_script,
                    "-RecordBaseline",
                    "-AppDir",
                    "antigravity-cli",
                    "-Cid",
                    "cid-ps-m1",
                    "-PythonPath",
                    sys.executable,
                    "-WhatIf",
                ],
            )
            self.assertEqual(r_wi_base.returncode, 0, f"{sh} RecordBaseline -WhatIf failed: {r_wi_base.stderr}")
            self.assertFalse(os.path.exists(ch_path))

        # Step 1: Record one-time baseline via Set-AgcChannel.ps1 -RecordBaseline
        r_base = self._run_ps(
            "pwsh",
            [
                "-File",
                set_script,
                "-RecordBaseline",
                "-AppDir",
                "antigravity-cli",
                "-Cid",
                "cid-ps-m1",
                "-PythonPath",
                sys.executable,
            ],
        )
        self.assertEqual(r_base.returncode, 0, f"Set-AgcChannel -RecordBaseline failed: {r_base.stderr}\n{r_base.stdout}")

        # Step 2: Simulate clean M1 compaction delta after baseline
        with open(tx, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "/compact"}) + "\n")
            f.write(json.dumps({"step_index": 3, "type": "CHECKPOINT", "status": "DONE"}) + "\n")

        # -WhatIf on -Enable MUST NOT enable channel or consume baseline
        for sh in _available_shells():
            r_wi = self._run_ps(
                sh,
                [
                    "-File",
                    set_script,
                    "-Enable",
                    "-AppDir",
                    "antigravity-cli",
                    "-VerifiedConversation",
                    "cid-ps-m1",
                    "-PythonPath",
                    sys.executable,
                    "-WhatIf",
                ],
            )
            self.assertEqual(r_wi.returncode, 0, f"{sh} Set-AgcChannel -WhatIf failed: {r_wi.stderr}")
            loaded_wi = state_mod.load_channels(self.test_env)
            self.assertNotIn("antigravity-cli", loaded_wi["channels"])

        # Step 3: Real enable through agc.compact.admin (consumes one-time baseline)
        r_en = self._run_ps(
            "pwsh",
            [
                "-File",
                set_script,
                "-Enable",
                "-AppDir",
                "antigravity-cli",
                "-VerifiedConversation",
                "cid-ps-m1",
                "-PythonPath",
                sys.executable,
            ],
        )
        self.assertEqual(r_en.returncode, 0, f"Set-AgcChannel -Enable failed: {r_en.stderr}\n{r_en.stdout}")
        loaded = state_mod.load_channels(self.test_env)
        self.assertTrue(loaded["channels"]["antigravity-cli"]["enabled"])
        self.assertEqual(loaded["channels"]["antigravity-cli"]["agyVersion"], "1.5.30")
        self.assertEqual(loaded["channels"]["antigravity-cli"]["host"], socket.gethostname())
        self.assertEqual(loaded["channels"]["antigravity-cli"]["baselineStepIndex"], 1)

        # Step 4: Reusing the consumed baseline MUST be rejected
        r_en_again = self._run_ps(
            "pwsh",
            [
                "-File",
                set_script,
                "-Enable",
                "-AppDir",
                "antigravity-cli",
                "-VerifiedConversation",
                "cid-ps-m1",
                "-PythonPath",
                sys.executable,
            ],
        )
        self.assertNotEqual(
            r_en_again.returncode,
            0,
            f"Consumed baseline must not be reusable via Set-AgcChannel -Enable: {r_en_again.stdout}",
        )


if __name__ == "__main__":
    unittest.main()
