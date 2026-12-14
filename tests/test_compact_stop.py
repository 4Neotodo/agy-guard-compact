"""Tests for Stop hook filtering, spawn creationflags, and cmd /c non-blocking E2E."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from agc.compact import spawn, state as state_mod, stop_hook, store
from tests._helpers import IsolatedTestCase, REPO_ROOT


class TestCompactStopAndSpawn(IsolatedTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        self.tx_path = store.transcript_path_for(self.store_root, "cid-stop-1")
        os.makedirs(os.path.dirname(self.tx_path), exist_ok=True)
        self._write_tx(tokens=450000)

    def _write_tx(self, *, tokens: int, user_text: str = "finish work") -> None:
        with open(self.tx_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": user_text}) + "\n")
            f.write(
                json.dumps(
                    {
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "input_tokens": tokens,
                        "cache_read_tokens": 0,
                    }
                )
                + "\n"
            )

    def _base_payload(self, **overrides) -> dict:
        p = {
            "hookEventName": "Stop",
            "conversationId": "cid-stop-1",
            "parentConversationId": "",
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": True,
            "continuationActive": False,
            "lastUserInput": "finish work",
            "transcriptPath": self.tx_path,
        }
        p.update(overrides)
        return p

    def test_stop_hook_filter_branches_and_never_emits_decision(self) -> None:
        env = self.make_env(AGC_IMMEDIATE_TOKENS="400000")
        rejected_cases = [
            self._base_payload(parentConversationId="parent-1"),
            self._base_payload(terminationReason="ERROR"),
            self._base_payload(terminationReason="USER_CANCELED"),
            self._base_payload(fullyIdle=False),
            self._base_payload(continuationActive=True),
            self._base_payload(lastUserInput="/compact"),
            self._base_payload(lastUserInput="<USER_REQUEST>\n/compact\n</USER_REQUEST>"),
            self._base_payload(
                transcriptPath=os.path.join(
                    self.temp_dir, "orca", "agy-sessions", "abc", "brain", "cid-stop-1", "transcript.jsonl"
                )
            ),
        ]

        with mock.patch("agc.compact.spawn.spawn_worker") as mock_spawn:
            for payload in rejected_cases:
                out = stop_hook.main(json.dumps(payload), env)
                self.assertEqual(out, "{}")
                self.assertNotIn("decision", out)
            mock_spawn.assert_not_called()

            # Below token threshold -> ignored
            self._write_tx(tokens=100000)
            self.assertEqual(stop_hook.main(json.dumps(self._base_payload()), env), "{}")
            mock_spawn.assert_not_called()

            # /compact <msg> with high tokens -> MUST schedule job!
            self._write_tx(tokens=450000, user_text="/compact keep summary")
            out_ok = stop_hook.main(
                json.dumps(self._base_payload(lastUserInput="/compact keep summary")),
                env,
            )
            self.assertEqual(out_ok, "{}")
            mock_spawn.assert_called_once()

        jobs_dir = state_mod.jobs_dir_path(env)
        jobs = [f for f in os.listdir(jobs_dir) if f.endswith(".json")]
        self.assertEqual(len(jobs), 1)
        with open(os.path.join(jobs_dir, jobs[0]), "r", encoding="utf-8") as f:
            job_data = json.load(f)
        self.assertEqual(job_data["cid"], "cid-stop-1")
        self.assertEqual(job_data["appDir"], "antigravity-cli")
        self.assertEqual(job_data["lastStepIndex"], 1)
        self.assertEqual(job_data["tokens"], 450000)
        self.assertTrue(store.is_valid_sha256_hex(job_data.get("prefixSha256")))

        # Cross-conversation transcriptPath (conversationId mismatch) must be rejected by Stop hook
        with mock.patch("agc.compact.spawn.spawn_worker") as mock_spawn_mismatch:
            out_mis = stop_hook.main(
                json.dumps(self._base_payload(conversationId="cid-different-session")),
                env,
            )
            self.assertEqual(out_mis, "{}")
            mock_spawn_mismatch.assert_not_called()

    def test_spawn_creationflags_primary_breakaway_fallback_and_no_pythonw(self) -> None:
        fake_job = os.path.join(self.state_dir, "jobs", "job.json")
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4321

        # 1. pythonw.exe exists -> primary flags (DETACHED | NEW_GROUP | BREAKAWAY)
        with (
            mock.patch("agc.compact.spawn.find_pythonw", return_value=r"C:\Python313\pythonw.exe"),
            mock.patch("subprocess.Popen", return_value=fake_proc) as m_popen,
        ):
            res = spawn.spawn_worker(fake_job, plugin_root=REPO_ROOT, environ=self.test_env)
            self.assertTrue(res.used_pythonw)
            self.assertFalse(res.degraded_no_breakaway)
            self.assertEqual(res.creationflags, spawn.PYTHONW_FLAGS_PRIMARY)
            _, kwargs = m_popen.call_args
            self.assertEqual(kwargs["creationflags"], spawn.PYTHONW_FLAGS_PRIMARY)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertTrue(kwargs["close_fds"])

        # 2. Breakaway raises OSError -> retries once without CREATE_BREAKAWAY_FROM_JOB
        with (
            mock.patch("agc.compact.spawn.find_pythonw", return_value=r"C:\Python313\pythonw.exe"),
            mock.patch(
                "subprocess.Popen",
                side_effect=[OSError("Access is denied by job object"), fake_proc],
            ) as m_popen,
        ):
            res2 = spawn.spawn_worker(fake_job, plugin_root=REPO_ROOT, environ=self.test_env)
            self.assertTrue(res2.used_pythonw)
            self.assertTrue(res2.degraded_no_breakaway)
            self.assertEqual(res2.creationflags, spawn.PYTHONW_FLAGS_FALLBACK)
            self.assertEqual(m_popen.call_count, 2)

        # 3. No pythonw.exe -> fallback to python.exe with CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        #    and NEVER DETACHED_PROCESS
        with (
            mock.patch("agc.compact.spawn.find_pythonw", return_value=None),
            mock.patch("subprocess.Popen", return_value=fake_proc) as m_popen,
        ):
            res3 = spawn.spawn_worker(fake_job, plugin_root=REPO_ROOT, environ=self.test_env)
            self.assertFalse(res3.used_pythonw)
            self.assertEqual(res3.creationflags, spawn.PYTHON_FALLBACK_FLAGS)
            self.assertEqual(res3.creationflags & spawn.DETACHED_PROCESS, 0)
            self.assertNotEqual(res3.creationflags & spawn.CREATE_NO_WINDOW, 0)

    def test_cmd_c_nonblocking_pipe_e2e_and_worker_survival(self) -> None:
        # Configure worker to sleep 0.6s after hook exits; cmd /c hook MUST return in < 1.0s!
        env = self.make_env(
            AGC_IMMEDIATE_TOKENS="400000",
            AGC_STOP_DELAY_SEC="0.6",
            PLUGIN_ROOT=REPO_ROOT,
        )
        hook_script = os.path.join(REPO_ROOT, "hooks", "stop.py")
        payload_bytes = json.dumps(self._base_payload()).encode("utf-8")

        t0 = time.monotonic()
        cmd_line = f'cmd /s /c ""{sys.executable}" -I -B "{hook_script}""'
        proc = subprocess.run(
            cmd_line,
            input=payload_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.temp_dir,
            env=env,
            timeout=5.0,
            check=False,
        )
        elapsed = time.monotonic() - t0

        self.assertEqual(
            proc.returncode,
            0,
            f"cmd /c failed: stderr={proc.stderr.decode('utf-8', 'replace')}",
        )
        self.assertEqual(proc.stdout.decode("utf-8", "replace").strip(), "{}")
        self.assertLess(elapsed, 1.0, f"Stop hook via cmd /c blocked for {elapsed:.2f}s")

        # Verify detached worker survived parent exit and consumed the job file after 0.6s delay
        jobs_dir = state_mod.jobs_dir_path(env)
        deadline = time.monotonic() + 4.0
        consumed = []
        while time.monotonic() < deadline:
            if os.path.isdir(jobs_dir):
                consumed = [f for f in os.listdir(jobs_dir) if f.endswith(".consumed")]
                if consumed:
                    break
            time.sleep(0.1)
        self.assertTrue(consumed, "Detached worker did not survive parent exit to consume job")


if __name__ == "__main__":
    unittest.main()
