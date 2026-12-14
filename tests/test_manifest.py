"""Manifest, cleanup, residue, protocol, and test-isolation compliance tests."""

from __future__ import annotations

import ast
import importlib
import inspect
import json
import os
import re
import unittest

from agc.common import failopen
from agc.guard import engine as guard_engine
from tests._helpers import IsolatedTestCase, REPO_ROOT, run_hook

EXPECTED_PRETOOL_MATCHER = (
    r"run_command|call_mcp_tool|mcp_tool|mcp_.*_(run_checks|apply_edits)"
)

FORBIDDEN_EXISTENCE_PATHS: tuple[str, ...] = (
    # Zero-footprint prohibited plugin assets (§1.3)
    "rules",
    "skills",
    "mcp_config.json",
    # Legacy deleted files/directories (§1.2)
    "bin/agy-hook",
    "bin/agy-idle-compact",
    "bin/t3-antigravity-idle-compact",
    "bin/t3-antigravity-sync-instances",
    "examples",
    "install.sh",
    "launchd",
    "systemd",
    "PROMPT.md",
    "tests/test_kit.py",
)

PRODUCTION_DIRS: tuple[str, ...] = ("agc", "hooks", "bin", "scripts")
PRODUCTION_FILES: tuple[str, ...] = ("plugin.json", "hooks.json")

FORBIDDEN_RESIDUE_RE = re.compile(
    r"fcntl|systemd|launchd|caveman|session-start|t3 thread|/usr/bin|\.local/bin|immutable=1"
)

FORBIDDEN_GUARD_PROTOCOL_RE = re.compile(
    r'"allow"|\'allow\'|\boverwrite\b|\bpermissionOverrides\b|\binjectSteps\b'
)


def _iter_production_files() -> list[str]:
    found: list[str] = []
    for rel in PRODUCTION_FILES:
        abs_path = os.path.join(REPO_ROOT, rel)
        if os.path.isfile(abs_path):
            found.append(abs_path)
    for rel_dir in PRODUCTION_DIRS:
        base_dir = os.path.join(REPO_ROOT, rel_dir)
        if not os.path.isdir(base_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for fname in sorted(filenames):
                if fname.endswith((".pyc", ".pyo")):
                    continue
                found.append(os.path.join(dirpath, fname))
    return sorted(found)


class TestManifestAndCompliance(IsolatedTestCase):
    def test_plugin_and_hooks_json_valid_utf8_and_bom_compatible(self) -> None:
        plugin_path = os.path.join(REPO_ROOT, "plugin.json")
        hooks_path = os.path.join(REPO_ROOT, "hooks.json")

        for label, path in (("plugin.json", plugin_path), ("hooks.json", hooks_path)):
            self.assertTrue(os.path.isfile(path), f"Missing {label}")
            with open(path, "rb") as f:
                raw_bytes = f.read()
            # Must decode cleanly as strict UTF-8 / UTF-8-SIG
            text = raw_bytes.decode("utf-8-sig")
            parsed = json.loads(text)
            self.assertIsInstance(parsed, dict, f"{label} must be a JSON object")

            # Verify UTF-8 BOM-prefixed copy parses identically with utf-8-sig
            bom_copy = os.path.join(self.temp_dir, f"bom_{label}")
            with open(bom_copy, "wb") as bf:
                bf.write(b"\xef\xbb\xbf" + text.encode("utf-8"))
            with open(bom_copy, "r", encoding="utf-8-sig") as bf:
                reparsed = json.load(bf)
            self.assertEqual(reparsed, parsed)

        with open(plugin_path, "r", encoding="utf-8-sig") as pf:
            plugin_obj = json.load(pf)
        self.assertEqual(plugin_obj.get("name"), "agy-guard-compact")
        self.assertIsInstance(plugin_obj.get("version"), str)
        self.assertTrue(plugin_obj["version"].strip())

    def test_hooks_json_only_pretooluse_and_stop_exact_matcher_and_scripts(self) -> None:
        hooks_path = os.path.join(REPO_ROOT, "hooks.json")
        with open(hooks_path, "r", encoding="utf-8-sig") as hf:
            hooks_data = json.load(hf)

        self.assertIsInstance(hooks_data, dict)
        self.assertTrue(hooks_data, "hooks.json must not be empty")

        seen_events: set[str] = set()
        pretool_entries: list[dict] = []
        stop_entries: list[dict] = []

        for group_name, group_val in hooks_data.items():
            self.assertIsInstance(group_val, dict, f"Hook group {group_name!r} must be a dict")
            for event_name, handlers in group_val.items():
                seen_events.add(event_name)
                self.assertIn(
                    event_name,
                    {"PreToolUse", "Stop"},
                    f"Forbidden hook event registered in hooks.json: {event_name!r}",
                )
                self.assertIsInstance(handlers, list)
                if event_name == "PreToolUse":
                    pretool_entries.extend(handlers)
                elif event_name == "Stop":
                    stop_entries.extend(handlers)

        self.assertEqual(seen_events, {"PreToolUse", "Stop"})
        self.assertEqual(len(pretool_entries), 1, "Expected exactly one PreToolUse matcher entry")
        self.assertEqual(len(stop_entries), 1, "Expected exactly one Stop hook entry")

        pre_entry = pretool_entries[0]
        self.assertEqual(pre_entry.get("matcher"), EXPECTED_PRETOOL_MATCHER)
        pre_hooks = pre_entry.get("hooks")
        self.assertIsInstance(pre_hooks, list)
        self.assertEqual(len(pre_hooks), 1)
        pre_cmd = pre_hooks[0].get("command", "")
        self._assert_valid_hook_command(pre_cmd, expected_rel_script=os.path.join("hooks", "pre_tool.py"))

        stop_entry = stop_entries[0]
        if "hooks" in stop_entry:
            stop_hooks = stop_entry["hooks"]
            self.assertIsInstance(stop_hooks, list)
            self.assertEqual(len(stop_hooks), 1)
            stop_cmd = stop_hooks[0].get("command", "")
        else:
            stop_cmd = stop_entry.get("command", "")
        self._assert_valid_hook_command(stop_cmd, expected_rel_script=os.path.join("hooks", "stop.py"))

    def _assert_valid_hook_command(self, command: str, *, expected_rel_script: str) -> None:
        self.assertIsInstance(command, str)
        self.assertTrue(
            command.startswith("python -I -B "),
            f"Hook command must invoke 'python -I -B ...', got: {command!r}",
        )
        script_part = command[len("python -I -B ") :].strip().strip('"')
        self.assertTrue(script_part, f"Hook command missing script path: {command!r}")
        norm_rel = os.path.normpath(script_part)
        self.assertEqual(
            os.path.normcase(norm_rel),
            os.path.normcase(os.path.normpath(expected_rel_script)),
        )
        abs_script = os.path.join(REPO_ROOT, norm_rel)
        self.assertTrue(os.path.isfile(abs_script), f"Referenced hook script missing: {abs_script}")

    def test_forbidden_paths_and_deleted_legacy_files_do_not_exist(self) -> None:
        for rel in FORBIDDEN_EXISTENCE_PATHS:
            abs_path = os.path.join(REPO_ROOT, *rel.split("/"))
            self.assertFalse(
                os.path.exists(abs_path),
                f"Forbidden or legacy path must not exist: {rel}",
            )

    def test_production_code_has_no_forbidden_residue_or_protocol_tokens(self) -> None:
        prod_files = _iter_production_files()
        self.assertGreaterEqual(len(prod_files), 20)

        residue_hits: list[str] = []
        proto_hits: list[str] = []

        for path in prod_files:
            rel = os.path.relpath(path, REPO_ROOT).replace("\\", "/")
            with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
                content = f.read()

            for lineno, line in enumerate(content.splitlines(), 1):
                m = FORBIDDEN_RESIDUE_RE.search(line)
                if m:
                    residue_hits.append(f"{rel}:{lineno}: matched {m.group(0)!r}")

            if (
                rel.startswith("agc/guard/")
                or rel.startswith("hooks/")
                or rel == "agc/common/failopen.py"
                or rel == "hooks.json"
            ):
                for lineno, line in enumerate(content.splitlines(), 1):
                    mp = FORBIDDEN_GUARD_PROTOCOL_RE.search(line)
                    if mp:
                        proto_hits.append(f"{rel}:{lineno}: matched {mp.group(0)!r}")

        self.assertEqual(residue_hits, [], "Forbidden residue found:\n" + "\n".join(residue_hits))
        self.assertEqual(
            proto_hits,
            [],
            "Forbidden protocol token found in guard/hooks:\n" + "\n".join(proto_hits),
        )

        # Runtime contract check: failopen rejects "allow" and hooks never emit forbidden tokens
        with self.assertRaises(ValueError):
            failopen.emit_pretool_decision("allow", "D-OUT", 1, "must fail")

        for cmd in ("git status", "Remove-Item -Recurse C:\\Windows", "git push -f origin feat"):
            out = guard_engine.main(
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
            if out is not None:
                self.assertIsNone(FORBIDDEN_GUARD_PROTOCOL_RE.search(out), out)
                obj = json.loads(out)
                self.assertIn(obj["decision"], {"deny", "force_ask"})
                self.assertEqual(set(obj.keys()), {"decision", "reason"})

        stop_proc = run_hook(
            os.path.join("hooks", "stop.py"),
            {"hookEventName": "Stop", "conversationId": "c1", "parentConversationId": "p1"},
            cwd=self.temp_dir,
            env=self.test_env,
        )
        self.assertEqual(stop_proc.returncode, 0)
        self.assertEqual(stop_proc.stderr, "")
        self.assertEqual(json.loads(stop_proc.stdout), {})
        self.assertIsNone(FORBIDDEN_GUARD_PROTOCOL_RE.search(stop_proc.stdout))

    def test_all_test_files_inherit_isolated_test_case(self) -> None:
        tests_dir = os.path.join(REPO_ROOT, "tests")
        test_files = sorted(
            f for f in os.listdir(tests_dir) if f.startswith("test_") and f.endswith(".py")
        )
        self.assertGreaterEqual(
            len(test_files),
            12,
            f"Expected at least 12 test_*.py files, found {len(test_files)}: {test_files}",
        )

        checked_classes: list[str] = []
        violations: list[str] = []

        for fname in test_files:
            fpath = os.path.join(tests_dir, fname)
            with open(fpath, "r", encoding="utf-8-sig") as f:
                source = f.read()
            tree = ast.parse(source, filename=fpath)
            ast_class_names = {
                node.name for node in tree.body if isinstance(node, ast.ClassDef)
            }

            mod_name = f"tests.{fname[:-3]}"
            mod = importlib.import_module(mod_name)
            for name, obj in inspect.getmembers(mod, inspect.isclass):
                if obj.__module__ != mod_name or name not in ast_class_names:
                    continue
                if issubclass(obj, unittest.TestCase):
                    checked_classes.append(f"{mod_name}.{name}")
                    if not issubclass(obj, IsolatedTestCase):
                        violations.append(f"{mod_name}.{name} does not inherit IsolatedTestCase")

        self.assertGreaterEqual(len(checked_classes), 12)
        self.assertEqual(violations, [], "Test isolation violations:\n" + "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
