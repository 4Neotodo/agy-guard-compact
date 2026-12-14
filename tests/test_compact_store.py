"""Tests for agc.compact.uri, agc.compact.discover, and agc.compact.store."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import json
import os
import shutil
import sqlite3
import sys
import unittest
from unittest import mock

from agc.compact import discover, store, uri
from tests._helpers import IsolatedTestCase

_CREATE_TABLE_SQL = """
CREATE TABLE conversation_summaries (
    conversation_id TEXT PRIMARY KEY,
    title TEXT,
    preview TEXT,
    step_count INTEGER,
    last_modified_time TEXT,
    workspace_uris TEXT,
    status TEXT,
    source TEXT,
    project_id TEXT,
    agent_name TEXT,
    parent_conversation_id TEXT,
    nesting_depth INTEGER,
    battle_id TEXT,
    winning_conversation_id TEXT,
    not_fully_idle NUMERIC,
    killed NUMERIC,
    last_user_input_time TEXT,
    last_user_input_step_index INTEGER,
    app_data_dir TEXT,
    raw_summary BLOB,
    group_id TEXT
)
"""


def _init_db(db_path: str, rows: list[dict], *, wal: bool = False) -> None:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(_CREATE_TABLE_SQL)
        for r in rows:
            defaults = {
                "conversation_id": "cid-1",
                "title": "Test",
                "preview": "",
                "step_count": 4,
                "last_modified_time": "2026-12-13T19:00:00.1234567+00:00",
                "workspace_uris": "[]",
                "status": store.IDLE_STATUS,
                "source": "CLI",
                "project_id": "",
                "agent_name": "",
                "parent_conversation_id": "",
                "nesting_depth": 0,
                "battle_id": "",
                "winning_conversation_id": "",
                "not_fully_idle": 0,
                "killed": 0,
                "last_user_input_time": "2026-12-13T18:59:00+00:00",
                "last_user_input_step_index": 0,
                "app_data_dir": "antigravity-cli",
                "raw_summary": b"",
                "group_id": "",
            }
            defaults.update(r)
            cols = ", ".join(defaults.keys())
            placeholders = ", ".join(f":{k}" for k in defaults.keys())
            conn.execute(f"INSERT INTO conversation_summaries ({cols}) VALUES ({placeholders})", defaults)
        conn.commit()


def _write_jsonl(path: str, items: list[dict], *, trailing_raw: bytes = b"") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        for obj in items:
            f.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
        if trailing_raw:
            f.write(trailing_raw)


class TestUriParsing(IsolatedTestCase):
    def test_windows_drive_and_percent_encodings(self) -> None:
        self.assertEqual(uri.file_uri_to_windows_path("file:///d%3A/a"), r"D:\a")
        self.assertEqual(uri.file_uri_to_windows_path("file:///C:/a%20b"), r"C:\a b")
        # Single decode only: %2520 must become %20, NOT space
        self.assertEqual(uri.file_uri_to_windows_path("file:///C:/foo%2520bar"), r"C:\foo%20bar")
        self.assertEqual(uri.file_uri_to_windows_path("file://localhost/c:/work/dir"), r"C:\work\dir")
        self.assertEqual(uri.file_uri_to_windows_path("file:///C:/"), "C:\\")

    def test_unc_and_chinese_paths(self) -> None:
        self.assertEqual(uri.file_uri_to_windows_path("file://server/share/x"), r"\\server\share\x")
        self.assertEqual(
            uri.file_uri_to_windows_path("file://filesrv/proj/a%20b/%E4%B8%AD%E6%96%87"),
            "\\\\filesrv\\proj\\a b\\\u4e2d\u6587",
        )
        self.assertEqual(
            uri.file_uri_to_windows_path("file:///D:/%E9%A1%B9%E7%9B%AE/%E6%B5%8B%E8%AF%95%201"),
            "D:\\\u9879\u76ee\\\u6d4b\u8bd5 1",
        )
        self.assertEqual(
            uri.file_uri_to_windows_path("file:///D:/\u4e2d\u6587/\u8def\u5f84"),
            "D:\\\u4e2d\u6587\\\u8def\u5f84",
        )

    def test_invalid_uris_and_workspace_list(self) -> None:
        for bad in (
            "",
            "   ",
            "http://example.com/a",
            "https://example.com/a",
            "file:///unix/no/drive",
            "file://server",
            "file://server/",
            "file:///C:/bad%FFutf8",
            "file:///C:relative",
        ):
            self.assertIsNone(uri.file_uri_to_windows_path(bad), f"Expected None for {bad!r}")

        self.assertEqual(uri.parse_workspace_uris(""), [])
        self.assertEqual(uri.parse_workspace_uris("not-json"), [])
        self.assertEqual(uri.parse_workspace_uris('{"a": 1}'), [])
        self.assertEqual(
            uri.parse_workspace_uris('["http://ignored", "file:///d%3A/proj"]'),
            [r"D:\proj"],
        )
        self.assertEqual(uri.first_workspace_path('["file:///d%3A/proj"]'), r"D:\proj")


class TestDiscoverAndStore(IsolatedTestCase):
    def test_discover_agy_bin_strict_in_test_mode(self) -> None:
        env_no_bin = self.make_env(AGC_AGY_BIN=None)
        with self.assertRaises(RuntimeError):
            discover.discover_agy_bin(env_no_bin)

        stub = self.write_agy_stub("print('1.5.30')\n")
        self.assertEqual(discover.discover_agy_bin(self.test_env).lower(), stub.lower())
        self.assertEqual(discover.get_agy_version(stub, self.test_env), "1.5.30")

    def test_classify_standard_vs_custom_orca_store(self) -> None:
        std_tx = os.path.join(
            self.gemini_dir,
            "antigravity-cli",
            "brain",
            "cid-1",
            ".system_generated",
            "logs",
            "transcript.jsonl",
        )
        root, app_dir, ch = discover.classify_transcript_store(std_tx, self.test_env)
        self.assertEqual(app_dir, "antigravity-cli")
        self.assertEqual(ch, "acp")
        self.assertEqual(root.lower(), os.path.join(self.gemini_dir, "antigravity-cli").lower())

        custom_tx = os.path.join(
            self.temp_dir,
            "orca",
            "agy-sessions",
            "deadbeef1234",
            "brain",
            "cid-2",
            ".system_generated",
            "logs",
            "transcript.jsonl",
        )
        _, custom_app, custom_ch = discover.classify_transcript_store(custom_tx, self.test_env)
        self.assertEqual(custom_app, "")
        self.assertEqual(custom_ch, "none")

    def test_f8_mirror_row_filtering_and_cross_store_dedup(self) -> None:
        desktop_db = os.path.join(self.gemini_dir, "antigravity", "conversation_summaries.db")
        cli_db = os.path.join(self.gemini_dir, "antigravity-cli", "conversation_summaries.db")

        _init_db(
            desktop_db,
            [
                {
                    "conversation_id": "shared-cid",
                    "app_data_dir": "antigravity",
                    "status": store.IDLE_STATUS,
                },
                {
                    "conversation_id": "empty-status",
                    "app_data_dir": "antigravity",
                    "status": "",
                },
                {
                    "conversation_id": "subagent-cid",
                    "app_data_dir": "antigravity",
                    "parent_conversation_id": "shared-cid",
                    "nesting_depth": 1,
                },
                {
                    "conversation_id": "empty-appdir",
                    "app_data_dir": "",
                    "status": store.IDLE_STATUS,
                },
            ],
        )
        _init_db(
            cli_db,
            [
                # Mirror row pointing to antigravity inside antigravity-cli DB (F8)
                {
                    "conversation_id": "shared-cid",
                    "app_data_dir": "antigravity",
                    "status": store.IDLE_STATUS,
                },
                {
                    "conversation_id": "mirror-empty-status",
                    "app_data_dir": "antigravity",
                    "status": "",
                },
                {
                    "conversation_id": "real-cli-cid",
                    "app_data_dir": "antigravity-cli",
                    "status": store.IDLE_STATUS,
                },
            ],
        )

        stores = discover.discover_stores(self.test_env)
        self.assertEqual({s.app_dir for s in stores}, {"antigravity", "antigravity-cli"})

        cli_store = [s for s in stores if s.app_dir == "antigravity-cli"][0]
        cli_rows = store.query_store_candidates(cli_store, environ=self.test_env)
        self.assertEqual([r.conversation_id for r in cli_rows], ["real-cli-cid"])

        all_rows = store.query_all_stores(stores, environ=self.test_env)
        by_cid = {r.conversation_id: r.app_dir for r in all_rows}
        self.assertEqual(by_cid, {"shared-cid": "antigravity", "real-cli-cid": "antigravity-cli"})

    def test_timestamp_parsing_seven_decimals(self) -> None:
        ts7 = store.parse_timestamp("2026-12-13T19:12:45.1234567+00:00")
        expected = datetime(2026, 12, 13, 19, 12, 45, 123456, tzinfo=timezone.utc).timestamp()
        self.assertAlmostEqual(ts7, expected, places=5)

        ts_z = store.parse_timestamp("2026-12-13T19:12:45.987654321Z")
        expected_z = datetime(2026, 12, 13, 19, 12, 45, 987654, tzinfo=timezone.utc).timestamp()
        self.assertAlmostEqual(ts_z, expected_z, places=5)

        self.assertIsNone(store.parse_timestamp(""))
        self.assertIsNone(store.parse_timestamp("not-a-timestamp"))

    def test_wal_readonly_sqlite_rejects_writes(self) -> None:
        db_path = os.path.join(self.gemini_dir, "antigravity", "conversation_summaries.db")
        _init_db(
            db_path,
            [{"conversation_id": "wal-cid", "app_data_dir": "antigravity"}],
            wal=True,
        )
        stores = discover.discover_stores(self.test_env)
        rows = store.query_all_stores(stores, environ=self.test_env)
        self.assertEqual([r.conversation_id for r in rows], ["wal-cid"])

        with contextlib.closing(store._open_readonly_sqlite(db_path)) as ro_conn:
            with self.assertRaises(sqlite3.OperationalError):
                ro_conn.execute(
                    "UPDATE conversation_summaries SET title = 'mutated' WHERE conversation_id = 'wal-cid'"
                )

    def test_negative_one_index_and_missing_transcript(self) -> None:
        missing = os.path.join(self.temp_dir, "does_not_exist.jsonl")
        res_missing = store.analyze_transcript(missing)
        self.assertFalse(res_missing.compactable)
        self.assertEqual(res_missing.reason, "transcript_missing")

        neg_tx = os.path.join(self.temp_dir, "neg_idx.jsonl")
        _write_jsonl(
            neg_tx,
            [
                {"step_index": -1, "type": "USER_INPUT", "content": "hello"},
                {
                    "step_index": -1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 500000,
                    "cache_read_tokens": 0,
                },
            ],
        )
        res_neg = store.analyze_transcript(neg_tx)
        self.assertFalse(res_neg.compactable)
        self.assertEqual(res_neg.reason, "no_valid_steps")

        # step_index == 0 must work properly (not treated as falsy)
        zero_tx = os.path.join(self.temp_dir, "zero_idx.jsonl")
        _write_jsonl(
            zero_tx,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "hello"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 120000,
                    "cache_read_tokens": 80000,
                },
            ],
        )
        res_zero = store.analyze_transcript(zero_tx)
        self.assertTrue(res_zero.compactable)
        self.assertEqual(res_zero.tokens, 200000)
        self.assertEqual(res_zero.last_user_input_step_index, 0)
        self.assertEqual(res_zero.last_step_index, 1)

        # DB row with last_user_input_step_index = -1 does not crash or index[-1]
        db_path = os.path.join(self.gemini_dir, "antigravity-cli", "conversation_summaries.db")
        _init_db(
            db_path,
            [
                {
                    "conversation_id": "neg-db-cid",
                    "app_data_dir": "antigravity-cli",
                    "last_user_input_step_index": -1,
                }
            ],
        )
        row = store.get_conversation_row(
            db_path,
            "antigravity-cli",
            os.path.dirname(db_path),
            "neg-db-cid",
            environ=self.test_env,
        )
        self.assertIsNotNone(row)
        self.assertEqual(row.last_user_input_step_index, -1)

    def test_stepped_tail_read_and_truncated_tail(self) -> None:
        # Build a > 300 KiB file where USER_INPUT is at start and GENERIC filler pushes it outside 256 KiB
        big_tx = os.path.join(self.temp_dir, "big_tail.jsonl")
        filler = "x" * 20000
        steps = [{"step_index": 0, "type": "USER_INPUT", "content": "analyze repo"}]
        for i in range(1, 20):
            steps.append({"step_index": i, "type": "GENERIC", "status": "DONE", "content": filler})
        steps.append(
            {
                "step_index": 20,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": 250000,
                "cache_read_tokens": 170000,
            }
        )
        _write_jsonl(big_tx, steps)
        self.assertGreater(os.path.getsize(big_tx), 256 * 1024)

        res = store.analyze_transcript(big_tx)
        self.assertTrue(res.compactable)
        self.assertEqual(res.tokens, 420000)
        self.assertGreater(res.window_bytes, 256 * 1024)

        # Build a > 1.1 MiB file to verify 1 MiB -> 4 MiB stepped tail expansion
        huge_tx = os.path.join(self.temp_dir, "huge_tail.jsonl")
        big_filler = "y" * 60000
        huge_steps = [{"step_index": 0, "type": "USER_INPUT", "content": "deep task"}]
        for i in range(1, 22):
            huge_steps.append({"step_index": i, "type": "GENERIC", "status": "DONE", "content": big_filler})
        huge_steps.append(
            {
                "step_index": 22,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": 180000,
                "cache_read_tokens": 20000,
            }
        )
        _write_jsonl(huge_tx, huge_steps)
        self.assertGreater(os.path.getsize(huge_tx), 1024 * 1024)
        res_huge = store.analyze_transcript(huge_tx)
        self.assertTrue(res_huge.compactable)
        self.assertEqual(res_huge.tokens, 200000)
        self.assertGreater(res_huge.window_bytes, 1024 * 1024)

        # Single trailing line > 256 KiB (e.g., 300 KiB PLANNER_RESPONSE) MUST expand to 1 MiB
        # across analyze_transcript, read_steps_after, and read_transcript_baseline!
        wide_tail_tx = os.path.join(self.temp_dir, "wide_single_tail.jsonl")
        _write_jsonl(
            wide_tail_tx,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "large response task"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 300000,
                    "cache_read_tokens": 0,
                    "content": "Z" * (300 * 1024),
                },
            ],
        )
        self.assertGreater(os.path.getsize(wide_tail_tx), 256 * 1024)

        res_wide = store.analyze_transcript(wide_tail_tx)
        self.assertTrue(res_wide.compactable, f"Expected compactable, got {res_wide}")
        self.assertEqual(res_wide.tokens, 300000)
        self.assertEqual(res_wide.last_step_index, 1)
        self.assertGreater(res_wide.window_bytes, 256 * 1024)

        delta_wide = store.read_steps_after(wide_tail_tx, baseline_step_index=0)
        self.assertTrue(delta_wide.ok, f"Expected delta ok, got {delta_wide}")
        self.assertEqual(len(delta_wide.steps), 1)
        self.assertEqual(delta_wide.steps[0]["step_index"], 1)

        base_wide = store.read_transcript_baseline(wide_tail_tx)
        self.assertIsNotNone(base_wide)
        self.assertEqual(base_wide[0], 1)
        self.assertEqual(base_wide[1], os.path.getsize(wide_tail_tx))

        # Truncated trailing line without newline -> partial_tail_writing -> skip
        trunc_tx = os.path.join(self.temp_dir, "trunc_tail.jsonl")
        _write_jsonl(
            trunc_tx,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "hi"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 300000,
                    "cache_read_tokens": 0,
                },
            ],
            trailing_raw=b'{"step_index": 2, "type": "PLANNER_RESPO',
        )
        res_trunc = store.analyze_transcript(trunc_tx)
        self.assertFalse(res_trunc.compactable)
        self.assertEqual(res_trunc.reason, "partial_tail_writing")

    def test_compact_with_message_and_status_not_done(self) -> None:
        # Exact /compact wrapped in <USER_REQUEST> -> NOT compactable
        tx_exact = os.path.join(self.temp_dir, "exact_compact.jsonl")
        _write_jsonl(
            tx_exact,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "<USER_REQUEST>\n/compact\n</USER_REQUEST>"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 500000,
                    "cache_read_tokens": 0,
                },
            ],
        )
        res_exact = store.analyze_transcript(tx_exact)
        self.assertFalse(res_exact.compactable)
        self.assertEqual(res_exact.reason, "last_user_input_compact")

        # /compact <msg> -> DOES NOT count as already compacted (compactable!)
        tx_arg = os.path.join(self.temp_dir, "compact_with_msg.jsonl")
        _write_jsonl(
            tx_arg,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "<USER_REQUEST>/compact keep test context</USER_REQUEST>"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "input_tokens": 300000,
                    "cache_read_tokens": 120000,
                },
            ],
        )
        res_arg = store.analyze_transcript(tx_arg)
        self.assertTrue(res_arg.compactable)
        self.assertEqual(res_arg.tokens, 420000)

        # status != DONE -> NOT compactable
        tx_running = os.path.join(self.temp_dir, "not_done.jsonl")
        _write_jsonl(
            tx_running,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "work"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "RUNNING",
                    "input_tokens": 500000,
                    "cache_read_tokens": 0,
                },
            ],
        )
        res_run = store.analyze_transcript(tx_running)
        self.assertFalse(res_run.compactable)
        self.assertEqual(res_run.reason, "planner_not_done")

    def test_pbtxt_archive_detection(self) -> None:
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        ann_dir = os.path.join(store_root, "annotations")
        os.makedirs(ann_dir, exist_ok=True)

        # Title mentions archived: true -> MUST NOT match
        with open(os.path.join(ann_dir, "cid-title.pbtxt"), "w", encoding="utf-8") as f:
            f.write('title: "Fix archived: true bug"\n')
        self.assertFalse(store.is_archived(store_root, "cid-title", environ=self.test_env))

        # True archive field on its own line -> MUST match
        with open(os.path.join(ann_dir, "cid-arch.pbtxt"), "w", encoding="utf-8") as f:
            f.write('title: "Done"\n  archived: true\n')
        self.assertTrue(store.is_archived(store_root, "cid-arch", environ=self.test_env))

        # Missing annotation -> False
        self.assertFalse(store.is_archived(store_root, "cid-none", environ=self.test_env))

        # Unreadable annotation (directory with same name triggers PermissionError/IsADirectoryError) -> None
        os.makedirs(os.path.join(ann_dir, "cid-unreadable.pbtxt"), exist_ok=True)
        self.assertIsNone(store.is_archived(store_root, "cid-unreadable", environ=self.test_env))

    def test_strict_delta_continuity_and_pe_version_readonly(self) -> None:
        tx = os.path.join(self.temp_dir, "strict_delta.jsonl")
        _write_jsonl(
            tx,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "start"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "input_tokens": 1000},
            ],
        )
        snap = store.read_transcript_baseline_snapshot(tx)
        self.assertIsNotNone(snap)
        self.assertEqual(snap.last_step_index, 1)
        self.assertEqual(snap.file_size, os.path.getsize(tx))
        self.assertEqual(len(snap.prefix_sha256), 64)

        # Clean delta passes with prefix continuity verification
        with open(tx, "ab") as f:
            f.write((json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "/compact"}) + "\n").encode("utf-8"))
            f.write((json.dumps({"step_index": 3, "type": "CHECKPOINT", "status": "DONE"}) + "\n").encode("utf-8"))
        ok_res = store.read_steps_after(
            tx,
            snap.last_step_index,
            snap.file_size,
            baseline_prefix_sha256=snap.prefix_sha256,
        )
        self.assertTrue(ok_res.ok, ok_res)
        self.assertEqual([s["step_index"] for s in ok_res.steps], [2, 3])

        # Non-monotonic step index after baseline -> rejected
        tx_nonmono = os.path.join(self.temp_dir, "strict_nonmono.jsonl")
        _write_jsonl(
            tx_nonmono,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "start"},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "status": "DONE"},
            ],
        )
        snap_nm = store.read_transcript_baseline_snapshot(tx_nonmono)
        self.assertIsNotNone(snap_nm)
        with open(tx_nonmono, "ab") as f:
            f.write((json.dumps({"step_index": 3, "type": "CHECKPOINT", "status": "DONE"}) + "\n").encode("utf-8"))
        nm_res = store.read_steps_after(
            tx_nonmono,
            snap_nm.last_step_index,
            snap_nm.file_size,
            baseline_prefix_sha256=snap_nm.prefix_sha256,
        )
        self.assertFalse(nm_res.ok)
        self.assertEqual(nm_res.reason, "non_monotonic_delta_step")

        # Pure read-only PE version query on sys.executable (never spawns a subprocess)
        py_ver = discover.read_pe_file_version(sys.executable)
        self.assertIsNotNone(py_ver)
        self.assertRegex(py_ver, r"^\d+\.\d+\.\d+\.\d+$")
        self.assertIsNone(discover.read_pe_file_version(os.path.join(self.temp_dir, "nonexistent.exe")))

        # Case-insensitive env lookup in get_desktop_ls_version (LocalAppData / PROGRAMFILES / PROGRAMFILES(X86))
        # strictly binding to resources\bin\language_server.exe (never Antigravity.exe)
        fake_la = os.path.join(self.temp_dir, "ci_la")
        fake_la_exe = os.path.join(fake_la, "Programs", "Antigravity", "resources", "bin", "language_server.exe")
        os.makedirs(os.path.dirname(fake_la_exe), exist_ok=True)
        shutil.copy2(sys.executable, fake_la_exe)
        self.assertEqual(
            discover.get_desktop_ls_version({"AGC_TEST_MODE": "0", "LocalAppData": fake_la}),
            py_ver,
        )

        fake_pf = os.path.join(self.temp_dir, "ci_pf")
        fake_pf_exe = os.path.join(fake_pf, "Antigravity", "resources", "bin", "language_server.exe")
        os.makedirs(os.path.dirname(fake_pf_exe), exist_ok=True)
        shutil.copy2(sys.executable, fake_pf_exe)
        self.assertEqual(
            discover.get_desktop_ls_version(
                {"AGC_TEST_MODE": "0", "LOCALAPPDATA": self.localappdata, "PROGRAMFILES": fake_pf}
            ),
            py_ver,
        )

        fake_pf86 = os.path.join(self.temp_dir, "ci_pf86")
        fake_pf86_exe = os.path.join(fake_pf86, "Antigravity", "resources", "bin", "language_server.exe")
        os.makedirs(os.path.dirname(fake_pf86_exe), exist_ok=True)
        shutil.copy2(sys.executable, fake_pf86_exe)
        self.assertEqual(
            discover.get_desktop_ls_version(
                {
                    "AGC_TEST_MODE": "0",
                    "LOCALAPPDATA": self.localappdata,
                    "PROGRAMFILES(X86)": fake_pf86,
                }
            ),
            py_ver,
        )

    def test_desktop_ls_version_ignores_antigravity_shell_on_ls_upgrade_or_missing(self) -> None:
        app_root = os.path.join(self.localappdata, "Programs", "Antigravity")
        bin_dir = os.path.join(app_root, "resources", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        app_exe = os.path.join(app_root, "Antigravity.exe")
        ls_exe = os.path.join(bin_dir, "language_server.exe")
        with open(app_exe, "wb") as f:
            f.write(b"MZ_SHELL")
        with open(ls_exe, "wb") as f:
            f.write(b"MZ_LS")

        ls_state: dict[str, str | None] = {"ver": "1.0.0.0"}
        queried: list[str] = []

        def fake_pe_ver(exe_path: str) -> str | None:
            queried.append(os.path.basename(exe_path).lower())
            if not os.path.isfile(exe_path):
                return None
            base = os.path.basename(exe_path).lower()
            if base == "antigravity.exe":
                return "1.0.0.0"
            if base == "language_server.exe":
                return ls_state["ver"]
            return None

        env_isolated = self.make_env(AGC_LS_VERSION=None)
        with mock.patch.object(discover, "read_pe_file_version", side_effect=fake_pe_ver):
            self.assertEqual(discover.get_desktop_ls_version(env_isolated), "1.0.0.0")

            # Upgrade language_server.exe to 2.0.0.0 while Antigravity.exe remains 1.0.0.0
            ls_state["ver"] = "2.0.0.0"
            self.assertEqual(discover.get_desktop_ls_version(env_isolated), "2.0.0.0")

            # Missing language_server.exe while Antigravity.exe remains 1.0.0.0 -> None (never Antigravity.exe)
            os.unlink(ls_exe)
            self.assertIsNone(discover.get_desktop_ls_version(env_isolated))

            # Unreadable language_server.exe version while Antigravity.exe remains 1.0.0.0 -> None
            with open(ls_exe, "wb") as f:
                f.write(b"MZ_BAD_LS")
            ls_state["ver"] = None
            self.assertIsNone(discover.get_desktop_ls_version(env_isolated))

        self.assertNotIn("antigravity.exe", queried)

    def test_strict_delta_rejects_out_of_order_and_duplicate_step_index(self) -> None:
        for label, delta_steps in (
            (
                "ooo_5_4",
                [
                    {"step_index": 5, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": 4, "type": "CHECKPOINT", "status": "DONE"},
                ],
            ),
            (
                "dup_2_2",
                [
                    {"step_index": 2, "type": "USER_INPUT", "content": "/compact"},
                    {"step_index": 2, "type": "CHECKPOINT", "status": "DONE"},
                ],
            ),
        ):
            tx = os.path.join(self.temp_dir, f"strict_{label}.jsonl")
            _write_jsonl(
                tx,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "start"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE"},
                ],
            )
            snap = store.read_transcript_baseline_snapshot(tx)
            self.assertIsNotNone(snap)
            with open(tx, "ab") as f:
                for st in delta_steps:
                    f.write((json.dumps(st) + "\n").encode("utf-8"))
            res = store.read_steps_after(
                tx,
                snap.last_step_index,
                snap.file_size,
                baseline_prefix_sha256=snap.prefix_sha256,
            )
            self.assertFalse(res.ok, f"{label}: expected rejection, got {res!r}")
            self.assertEqual(res.reason, "non_monotonic_delta_step")

    def test_single_segment_cid_and_transcript_realpath_containment(self) -> None:
        store_root = os.path.join(self.gemini_dir, "antigravity-cli")
        ide_dir = os.path.join(self.gemini_dir, "antigravity-ide", "brain", "not-cli")
        bad_cids = (
            "",
            "   ",
            " cid-1",
            "cid-1 ",
            ".",
            "..",
            r"..\outside",
            "a/b",
            r"a\b",
            "cid.",
            "cid:stream",
            ide_dir,
        )
        for bad in bad_cids:
            self.assertFalse(store.is_valid_conversation_id(bad), f"Expected invalid cid: {bad!r}")
            with self.assertRaises(ValueError):
                store.transcript_path_for(store_root, bad)
            with self.assertRaises(ValueError):
                store.annotation_path_for(store_root, bad)
            self.assertIsNone(store.is_archived(store_root, bad, environ=self.test_env))

        # SQLite rows with invalid conversation_id are dropped before any path join
        db_path = os.path.join(store_root, "conversation_summaries.db")
        _init_db(
            db_path,
            [
                {"conversation_id": ide_dir, "app_data_dir": "antigravity-cli"},
                {"conversation_id": r"..\escape", "app_data_dir": "antigravity-cli"},
                {"conversation_id": "valid-cid-1", "app_data_dir": "antigravity-cli"},
            ],
        )
        stores = discover.discover_stores(self.test_env)
        cli_store = [s for s in stores if s.app_dir == "antigravity-cli"][0]
        rows = store.query_store_candidates(cli_store, environ=self.test_env)
        self.assertEqual([r.conversation_id for r in rows], ["valid-cid-1"])
        self.assertIsNone(
            store.get_conversation_row(db_path, "antigravity-cli", store_root, ide_dir, environ=self.test_env)
        )

        # Canonical + realpath transcript containment
        valid_tx = store.transcript_path_for(store_root, "valid-cid-1")
        _write_jsonl(valid_tx, [{"step_index": 0, "type": "USER_INPUT", "content": "ok"}])
        ok_good, _ = store.is_transcript_within_store(store_root, "valid-cid-1", valid_tx)
        self.assertTrue(ok_good)

        other_tx = store.transcript_path_for(store_root, "valid-cid-2")
        _write_jsonl(other_tx, [{"step_index": 0, "type": "USER_INPUT", "content": "other"}])
        ok_cross, _ = store.is_transcript_within_store(store_root, "valid-cid-1", other_tx)
        self.assertFalse(ok_cross)

        # Simulated realpath escape (e.g. junction/symlink pointing to antigravity-ide) MUST be rejected
        escaped_real = os.path.join(ide_dir, ".system_generated", "logs", "transcript.jsonl")
        orig_realpath = os.path.realpath

        def fake_realpath(p: str) -> str:
            if os.path.normcase(os.path.abspath(p)) == os.path.normcase(os.path.abspath(valid_tx)):
                return escaped_real
            return orig_realpath(p)

        with mock.patch("os.path.realpath", side_effect=fake_realpath):
            ok_esc, reason_esc = store.is_transcript_within_store(store_root, "valid-cid-1", valid_tx)
        self.assertFalse(ok_esc)
        self.assertEqual(reason_esc, "transcript_realpath_escape")


if __name__ == "__main__":
    unittest.main()
