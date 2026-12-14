"""Tests for agc.compact.lock (msvcrt cross-process mutex) and agc.compact.state."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest

from agc.compact import channels, lock as lock_mod, state as state_mod
from tests._helpers import IsolatedTestCase, REPO_ROOT


class TestLockAndState(IsolatedTestCase):
    def test_cross_process_lock_contention_and_crash_recovery(self) -> None:
        lock_path = os.path.join(self.state_dir, "test.lock")
        ready_file = os.path.join(self.temp_dir, "lock_ready.txt")

        holder_code = (
            "import os, sys, time\n"
            f"sys.path.insert(0, {REPO_ROOT!r})\n"
            "from agc.compact.lock import FileLock\n"
            f"fl = FileLock({lock_path!r})\n"
            "assert fl.acquire()\n"
            f"with open({ready_file!r}, 'w', encoding='utf-8') as f: f.write('ready')\n"
            "time.sleep(30)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", holder_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(self.test_env),
        )
        try:
            deadline = time.monotonic() + 5.0
            while not os.path.isfile(ready_file) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(os.path.isfile(ready_file), "Holder subprocess failed to acquire lock")

            # Contention: parent MUST fail to acquire without raising
            with lock_mod.FileLock(lock_path, environ=self.test_env) as fl_contend:
                self.assertFalse(fl_contend.acquired)

            # Abruptly kill holder (simulates crash without unlock)
            proc.kill()
            proc.wait(timeout=5.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        # After holder crash, OS releases lock and parent can re-acquire cleanly
        with lock_mod.FileLock(lock_path, environ=self.test_env) as fl_after:
            self.assertTrue(fl_after.acquired)

        # Idempotent release
        fl_after.release()

    def test_atomic_write_retry_and_exhaustion_cleanup(self) -> None:
        target = os.path.join(self.state_dir, "retry.json")
        calls = {"n": 0}
        sleeps: list[float] = []

        def flaky_replace(src: str, dst: str) -> None:
            calls["n"] += 1
            if calls["n"] < 4:
                err = PermissionError(13, "sharing violation")
                err.winerror = 32  # type: ignore[attr-defined]
                raise err
            os.replace(src, dst)

        state_mod.atomic_write_json(
            target,
            {"ok": True},
            environ=self.test_env,
            max_retries=5,
            retry_delay_sec=0.2,
            sleep_fn=sleeps.append,
            replace_fn=flaky_replace,
        )
        self.assertEqual(calls["n"], 4)
        self.assertEqual(len(sleeps), 3)
        self.assertTrue(os.path.isfile(target))

        # Exhausted retries must raise and leave zero leftover .tmp files
        def always_locked(src: str, dst: str) -> None:
            err = PermissionError(13, "access denied")
            err.winerror = 5  # type: ignore[attr-defined]
            raise err

        with self.assertRaises(PermissionError):
            state_mod.atomic_write_json(
                target,
                {"ok": False},
                environ=self.test_env,
                max_retries=5,
                retry_delay_sec=0.01,
                sleep_fn=lambda _: None,
                replace_fn=always_locked,
            )
        leftovers = [f for f in os.listdir(self.state_dir) if f.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_corrupt_state_raises_and_does_not_rebuild(self) -> None:
        st_path = state_mod.state_file_path(self.test_env)
        os.makedirs(os.path.dirname(st_path), exist_ok=True)
        with open(st_path, "w", encoding="utf-8") as f:
            f.write("{corrupt json")

        with self.assertRaises(state_mod.StateCorruptError):
            state_mod.load_state(self.test_env)

        # File must remain untouched (no silent rebuild)
        with open(st_path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "{corrupt json")

        # Wrong schema version also raises StateCorruptError
        with open(st_path, "w", encoding="utf-8") as f:
            f.write('{"version": 1, "compacted": {}, "inFlight": null, "channelHealth": {}}')
        with self.assertRaises(state_mod.StateCorruptError):
            state_mod.load_state(self.test_env)

    def test_prune_preserves_inflight_unresolved_and_channel_health(self) -> None:
        st = state_mod.default_state()
        st["channelHealth"]["acp"] = {
            "consecutiveErrors": 3,
            "disabled": True,
            "reason": "unresolved:antigravity-cli:cid-u1",
        }
        st["inFlight"] = {
            "cid": "cid-inflight",
            "appDir": "antigravity-cli",
            "channel": "acp",
            "baselineLastStepIndex": 10,
            "baselineFileSize": 500,
            "phase": "prompt_sent",
            "startedAt": 1.0,
        }
        # Oldest entries are unresolved and inFlight — MUST survive pruning!
        st["compacted"]["antigravity-cli:cid-u1"] = {
            "cid": "cid-u1",
            "appDir": "antigravity-cli",
            "lastStepIndex": 5,
            "attemptedAt": 1.0,
            "tokensBefore": 400000,
            "channel": "acp",
            "status": "unresolved",
            "detail": "eof",
        }
        st["compacted"]["antigravity-cli:cid-inflight"] = {
            "cid": "cid-inflight",
            "appDir": "antigravity-cli",
            "lastStepIndex": 10,
            "attemptedAt": 2.0,
            "tokensBefore": 400000,
            "channel": "acp",
            "status": "ok",
            "detail": "prev",
        }
        for i in range(230):
            cid_i = f"cid-{i:03d}"
            st["compacted"][f"antigravity-cli:{cid_i}"] = {
                "cid": cid_i,
                "appDir": "antigravity-cli",
                "lastStepIndex": i,
                "attemptedAt": float(100 + i),
                "tokensBefore": 200000,
                "channel": "acp",
                "status": "ok",
                "detail": "ok",
            }

        state_mod.save_state(st, self.test_env)
        loaded = state_mod.load_state(self.test_env)
        self.assertEqual(len(loaded["compacted"]), state_mod.MAX_COMPACTED_ENTRIES)
        self.assertIn("antigravity-cli:cid-u1", loaded["compacted"])
        self.assertIn("antigravity-cli:cid-inflight", loaded["compacted"])
        self.assertIn("antigravity-cli:cid-229", loaded["compacted"])
        self.assertNotIn("antigravity-cli:cid-000", loaded["compacted"])
        self.assertIsNotNone(loaded["inFlight"])
        self.assertTrue(loaded["channelHealth"]["acp"]["disabled"])
        # Even after cid-000 was pruned from compacted (>200 ok entries), its dedup table entry survives!
        self.assertIn("antigravity-cli:cid-000", loaded["dedup"])
        blocked_pruned, reason_pruned = channels.is_dedup_or_cooldown_blocked(
            loaded, "antigravity-cli", "cid-000", 0, now=999999.0, cooldown_sec=60.0
        )
        self.assertTrue(blocked_pruned)
        self.assertEqual(reason_pruned, "already_compacted")

    def test_set_compacted_record_protects_ok_from_pending_manual_overwrite(self) -> None:
        st = state_mod.default_state()
        key = state_mod.make_compacted_key("antigravity-cli", "cid-protected")
        state_mod.set_compacted_record(
            st,
            key,
            {
                "lastStepIndex": 4,
                "attemptedAt": 1000.0,
                "tokensBefore": 200000,
                "channel": "acp",
                "status": "ok",
                "detail": "checkpoint_verified",
            },
        )
        written = state_mod.set_compacted_record(
            st,
            key,
            {
                "lastStepIndex": 6,
                "attemptedAt": 2000.0,
                "tokensBefore": 250000,
                "channel": "acp",
                "status": "pending_manual",
                "detail": "agy_version_mismatch",
            },
        )
        self.assertFalse(written)
        self.assertEqual(st["compacted"][key]["status"], "ok")
        self.assertEqual(st["compacted"][key]["lastStepIndex"], 4)

    def test_strict_state_validation_rejects_corrupt_entries_and_high_water_mark_persists(self) -> None:
        st_path = state_mod.state_file_path(self.test_env)
        os.makedirs(os.path.dirname(st_path), exist_ok=True)
        bad_payloads = [
            '{"version":2,"compacted":{"antigravity-cli:c1":"broken"},"dedup":{},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
            '{"version":2,"compacted":{"antigravity-cli:c1":{"status":"bogus","lastStepIndex":1}},"dedup":{},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
            '{"version":2,"compacted":{"antigravity-cli:c1":{"status":"ok","lastStepIndex":true}},"dedup":{},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
            '{"version":2,"compacted":{},"dedup":{"antigravity-cli:c1":{"status":"ok","lastStepIndex":3,"completedSteps":[true]}},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
            '{"version":2,"compacted":{},"dedup":{"antigravity-cli:c1":{"status":"ok","lastStepIndex":3,"maxCompletedStepIndex":"3"}},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
            '{"version":2,"compacted":{},"dedup":{"antigravity-cli:c1":{"status":"ok","lastStepIndex":3,"attemptedAt":NaN}},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
            '{"version":2,"compacted":{"antigravity-cli:c1":{"status":"resolved","lastStepIndex":3,"resolvedAt":"2026-12-14T00:00:00Z"}},"dedup":{},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
            '{"version":2,"compacted":{"antigravity-cli:c1":{"status":"ok","lastStepIndex":3,"finishedAt":Infinity}},"dedup":{},"inFlight":null,"channelHealth":{"acp":{"consecutiveErrors":0,"disabled":false,"reason":""}}}',
        ]
        for raw in bad_payloads:
            with open(st_path, "w", encoding="utf-8") as f:
                f.write(raw)
            with self.assertRaises(state_mod.StateCorruptError, msg=f"Expected StateCorruptError for {raw}"):
                state_mod.load_state(self.test_env)

        # Monotonic maxCompletedStepIndex survives beyond MAX_DEDUP_STEP_HISTORY (32)
        os.unlink(st_path)
        st = state_mod.default_state()
        key = state_mod.make_compacted_key("antigravity-cli", "cid-hwm")
        for idx, step in enumerate(range(1, 40)):
            state_mod.set_compacted_record(
                st,
                key,
                {
                    "lastStepIndex": step,
                    "attemptedAt": 1000.0 + idx * 100.0,
                    "tokensBefore": 200000,
                    "channel": "acp",
                    "status": "ok",
                    "detail": "checkpoint_verified",
                },
            )
        state_mod.save_state(st, self.test_env)
        reloaded = state_mod.load_state(self.test_env)
        self.assertEqual(reloaded["dedup"][key]["maxCompletedStepIndex"], 39)
        self.assertLessEqual(len(reloaded["dedup"][key]["completedSteps"]), state_mod.MAX_DEDUP_STEP_HISTORY)
        blocked_1, _ = channels.is_dedup_or_cooldown_blocked(
            reloaded, "antigravity-cli", "cid-hwm", 1, now=999999.0, cooldown_sec=60.0
        )
        blocked_40, _ = channels.is_dedup_or_cooldown_blocked(
            reloaded, "antigravity-cli", "cid-hwm", 40, now=999999.0, cooldown_sec=60.0
        )
        self.assertTrue(blocked_1)
        self.assertFalse(blocked_40)

    def test_strict_inflight_and_attempted_at_validation(self) -> None:
        st_path = state_mod.state_file_path(self.test_env)
        os.makedirs(os.path.dirname(st_path), exist_ok=True)
        base_inf = {
            "cid": "cid-valid",
            "appDir": "antigravity-cli",
            "channel": "acp",
            "baselineLastStepIndex": 4,
            "baselineFileSize": 200,
            "phase": "prompt_sent",
            "startedAt": 1_800_000_000.0,
        }
        bad_inflights = [
            {k: v for k, v in base_inf.items() if k != "baselineLastStepIndex"},
            {**base_inf, "baselineLastStepIndex": True},
            {**base_inf, "baselineLastStepIndex": -1},
            {k: v for k, v in base_inf.items() if k != "cid"},
            {**base_inf, "cid": r"..\escape"},
            {k: v for k, v in base_inf.items() if k != "appDir"},
            {**base_inf, "appDir": ""},
            {**base_inf, "appDir": "custom-unknown"},
            {k: v for k, v in base_inf.items() if k != "channel"},
            {**base_inf, "phase": "unknown_phase"},
            {k: v for k, v in base_inf.items() if k != "startedAt"},
            {**base_inf, "startedAt": None},
            {**base_inf, "startedAt": 0.0},
            {**base_inf, "startedAt": True},
        ]
        for bad_inf in bad_inflights:
            with self.assertRaises(state_mod.StateCorruptError, msg=f"bad inFlight: {bad_inf!r}"):
                state_mod.validate_in_flight(bad_inf)
            st_obj = state_mod.default_state()
            st_obj["inFlight"] = bad_inf
            with open(st_path, "w", encoding="utf-8") as sf:
                import json

                json.dump(st_obj, sf)
            with self.assertRaises(state_mod.StateCorruptError, msg=f"load_state bad inFlight: {bad_inf!r}"):
                state_mod.load_state(self.test_env)

        # Every status in compacted (including error/pending_manual/skip_cwd) and every entry in dedup
        # requires full canonical fields {cid, appDir, channel, status, lastStepIndex, attemptedAt}.
        import json

        for status in ("ok", "unresolved", "resolved", "error", "pending_manual", "skip_cwd"):
            for bad_ts in ("__MISSING__", None, 0, -10.0, True):
                rec = {
                    "cid": "c-att",
                    "appDir": "antigravity-cli",
                    "channel": "acp",
                    "status": status,
                    "lastStepIndex": 2,
                }
                if bad_ts != "__MISSING__":
                    rec["attemptedAt"] = bad_ts
                st_c = state_mod.default_state()
                st_c["compacted"]["antigravity-cli:c-att"] = rec
                with open(st_path, "w", encoding="utf-8") as sf:
                    json.dump(st_c, sf)
                with self.assertRaises(state_mod.StateCorruptError):
                    state_mod.load_state(self.test_env)

                if status in state_mod.VALID_DEDUP_STATUSES:
                    st_d = state_mod.default_state()
                    st_d["dedup"]["antigravity-cli:c-att"] = dict(rec)
                    with open(st_path, "w", encoding="utf-8") as sf:
                        json.dump(st_d, sf)
                    with self.assertRaises(state_mod.StateCorruptError):
                        state_mod.load_state(self.test_env)

        # Canonical pending_manual and skip_cwd records remain valid and do NOT block first enable
        st_pm = state_mod.default_state()
        st_pm["compacted"]["antigravity-cli:c-pm"] = {
            "cid": "c-pm",
            "appDir": "antigravity-cli",
            "channel": "acp",
            "status": "pending_manual",
            "lastStepIndex": 2,
            "attemptedAt": 1_800_000_000.0,
        }
        st_pm["compacted"]["antigravity-cli:c-cwd"] = {
            "cid": "c-cwd",
            "appDir": "antigravity-cli",
            "channel": "acp",
            "status": "skip_cwd",
            "lastStepIndex": 2,
            "attemptedAt": 1_800_000_000.0,
        }
        with open(st_path, "w", encoding="utf-8") as sf:
            json.dump(st_pm, sf)
        loaded_pm = state_mod.load_state(self.test_env)
        self.assertEqual(loaded_pm["compacted"]["antigravity-cli:c-pm"]["status"], "pending_manual")
        blocked_pm, _ = channels.is_dedup_or_cooldown_blocked(
            loaded_pm, "antigravity-cli", "c-pm", 2, now=1_800_000_010.0, cooldown_sec=1800.0
        )
        self.assertFalse(blocked_pm)
        blocked_cwd, _ = channels.is_dedup_or_cooldown_blocked(
            loaded_pm, "antigravity-cli", "c-cwd", 2, now=1_800_000_010.0, cooldown_sec=1800.0
        )
        self.assertFalse(blocked_cwd)

    def test_reentrant_global_lock_same_thread_and_cross_thread_and_cross_process(self) -> None:
        import threading

        self.assertIs(lock_mod.GlobalLock, lock_mod.FileLock)
        lock_path = os.path.join(self.state_dir, "reentrant.lock")

        probe_code = (
            "import sys\n"
            f"sys.path.insert(0, {REPO_ROOT!r})\n"
            "from agc.compact.lock import GlobalLock\n"
            f"with GlobalLock({lock_path!r}) as gl:\n"
            "    sys.exit(0 if gl.acquired else 3)\n"
        )

        def _subprocess_can_acquire() -> bool:
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c", probe_code],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(self.test_env),
                timeout=10.0,
                check=False,
            )
            return proc.returncode == 0

        with lock_mod.GlobalLock(lock_path, environ=self.test_env) as outer:
            self.assertTrue(outer.acquired)
            # Same-thread reentrant acquisition MUST succeed via refcount
            with lock_mod.GlobalLock(lock_path, environ=self.test_env) as inner:
                self.assertTrue(inner.acquired)
                # Another thread in the same process MUST NOT acquire while held
                other_thread_res: list[bool] = []

                def _try_other_thread() -> None:
                    with lock_mod.GlobalLock(lock_path, environ=self.test_env) as t_lock:
                        other_thread_res.append(t_lock.acquired)

                th = threading.Thread(target=_try_other_thread)
                th.start()
                th.join(timeout=5.0)
                self.assertEqual(other_thread_res, [False])
                # Cross-process contention MUST fail while held
                self.assertFalse(_subprocess_can_acquire())

            # After inner exits, outer STILL holds the OS lock -> subprocess MUST still fail
            self.assertFalse(_subprocess_can_acquire())

        # After outer exits (refcount == 0), subprocess MUST cleanly acquire
        self.assertTrue(_subprocess_can_acquire())

    def test_reset_at_schema_validation_for_state_and_channels(self) -> None:
        import json

        st_path = state_mod.state_file_path(self.test_env)
        ch_path = state_mod.channels_file_path(self.test_env)

        st_ok = state_mod.default_state()
        st_ok["resetAt"] = 1_820_000_000.5
        state_mod.save_state(st_ok, self.test_env)
        self.assertEqual(state_mod.load_state(self.test_env)["resetAt"], 1_820_000_000.5)

        ch_ok = state_mod.default_channels()
        ch_ok["resetAt"] = 1_820_000_000.5
        state_mod.save_channels(ch_ok, self.test_env)
        self.assertEqual(state_mod.load_channels(self.test_env)["resetAt"], 1_820_000_000.5)

        for bad_val in (0, -5.0, True, "bad", []):
            st_bad = state_mod.default_state()
            st_bad["resetAt"] = bad_val
            with open(st_path, "w", encoding="utf-8") as sf:
                json.dump(st_bad, sf)
            with self.assertRaises(state_mod.StateCorruptError):
                state_mod.load_state(self.test_env)

            ch_bad = state_mod.default_channels()
            ch_bad["resetAt"] = bad_val
            with open(ch_path, "w", encoding="utf-8") as cf:
                json.dump(ch_bad, cf)
            with self.assertRaises(state_mod.ChannelsCorruptError):
                state_mod.load_channels(self.test_env)

    def test_atomic_write_fsync_oserror_propagates_cleans_tmp_and_preserves_target(self) -> None:
        import errno
        import json
        from unittest import mock

        target = os.path.join(self.state_dir, "fsync_target.json")
        original = {"version": 2, "sentinel": "keep_me"}
        with open(target, "w", encoding="utf-8", newline="\n") as f:
            json.dump(original, f)

        def _fail_fsync(_fd: int) -> None:
            raise OSError(errno.EIO, "simulated fsync EIO")

        with mock.patch.object(os, "fsync", side_effect=_fail_fsync):
            with self.assertRaises(OSError) as ctx_direct:
                state_mod.atomic_write_json(
                    target,
                    {"version": 2, "sentinel": "must_not_overwrite"},
                    environ=self.test_env,
                )
        self.assertEqual(ctx_direct.exception.errno, errno.EIO)
        with open(target, "r", encoding="utf-8") as f:
            self.assertEqual(json.load(f), original)
        self.assertEqual([n for n in os.listdir(self.state_dir) if n.endswith(".tmp")], [])

        # save_state must also propagate fsync EIO without overwriting existing state.json
        st_orig = state_mod.default_state()
        state_mod.save_state(st_orig, self.test_env)
        st_mut = state_mod.default_state()
        st_mut["inFlight"] = {
            "cid": "cid-fsync",
            "appDir": "antigravity-cli",
            "channel": "acp",
            "baselineLastStepIndex": 1,
            "baselineFileSize": 64,
            "phase": "prompt_sent",
            "startedAt": 1_830_000_000.0,
        }
        with mock.patch.object(os, "fsync", side_effect=_fail_fsync):
            with self.assertRaises(OSError) as ctx_save:
                state_mod.save_state(st_mut, self.test_env)
        self.assertEqual(ctx_save.exception.errno, errno.EIO)
        self.assertIsNone(state_mod.load_state(self.test_env)["inFlight"])
        self.assertEqual([n for n in os.listdir(self.state_dir) if n.endswith(".tmp")], [])


if __name__ == "__main__":
    unittest.main()
