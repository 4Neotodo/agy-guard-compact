"""Unit tests for PreToolUse command extraction (F4/F5, agy-fast, A-UNCHK, base_unknown)."""

from __future__ import annotations

import json
import os
import unittest

from agc.guard import engine, extract
from tests._helpers import IsolatedTestCase


class TestGuardExtract(IsolatedTestCase):
    def _eval(self, payload: dict, env: dict[str, str] | None = None) -> dict | None:
        raw = engine.main(json.dumps(payload), env or self.test_env)
        if raw is None:
            return None
        return json.loads(raw)

    def test_run_command_shapes(self) -> None:
        outside = os.path.join(self.test_root, "outside")
        for payload in (
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": f"Remove-Item -Recurse '{outside}'"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
            {
                "tool_name": "run_command",
                "tool_input": {"command_line": f"Remove-Item -r '{outside}'"},
                "cwd": self.workspace_dir,
                "workspace_paths": [self.workspace_dir],
            },
            {
                "toolCall": {
                    "name": "run_command",
                    "arguments": {"CommandLine": f"Remove-Item -Rec '{outside}'"},
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            },
        ):
            res = self._eval(payload)
            self.assertIsNotNone(res)
            self.assertEqual(res["decision"], "deny")
            self.assertIn("D-OUT cmd#1:", res["reason"])

    def test_eager_mcp_agy_fast_variants_and_non_agy_fast_passthrough(self) -> None:
        outside = os.path.join(self.test_root, "outside")
        for tool in (
            "mcp_agy-fast_fast_run_checks",
            "mcp_agy-fast_run_checks",
            "mcp_fast_run_checks",
            "MCP_AGY-FAST_FAST_RUN_CHECKS",
        ):
            res = self._eval(
                {
                    "toolName": tool,
                    "toolInput": {"commands": [f"rd /s /q \"{outside}\""]},
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            )
            self.assertIsNotNone(res, tool)
            self.assertEqual(res["decision"], "deny")
            self.assertIn("D-OUT cmd#1:", res["reason"])

        # Non-agy-fast servers with same tool suffix must pass through (0 bytes / None)
        for tool in (
            "mcp_other_run_checks",
            "mcp_my_fast_run_checks",
            "mcp_other_apply_edits",
            "mcp_agy-fast_fast_batch_search",
        ):
            res = self._eval(
                {
                    "toolName": tool,
                    "toolInput": {"commands": [f"rd /s /q \"{outside}\""]},
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            )
            self.assertIsNone(res, tool)

    def test_lazy_mcp_call_and_multilayer_arguments(self) -> None:
        outside = os.path.join(self.test_root, "outside")
        inner_cmds = json.dumps(["echo ok", f'rd/s/q "{outside}"'])
        args_layer1 = json.dumps({"commands": inner_cmds})
        args_layer2 = json.dumps(args_layer1)

        for wrapper in ("call_mcp_tool", "mcp_tool"):
            res = self._eval(
                {
                    "toolName": wrapper,
                    "toolInput": {
                        "ServerName": "agy-fast_fast",
                        "ToolName": "run_checks",
                        "Arguments": args_layer2,
                    },
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            )
            self.assertIsNotNone(res, wrapper)
            self.assertEqual(res["decision"], "deny")
            self.assertIn("D-OUT cmd#2:", res["reason"])

        # Lazy call for non-agy-fast server passes through
        res_other = self._eval(
            {
                "toolName": "call_mcp_tool",
                "toolInput": {
                    "server_name": "other_server",
                    "tool_name": "run_checks",
                    "arguments": {"commands": [f'rd /s /q "{outside}"']},
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNone(res_other)

    def test_run_checks_mixed_array_strictest_and_later_item_hit(self) -> None:
        outside = os.path.join(self.test_root, "outside")
        # Mixed array: safe, force_ask (git push -f), deny (D-OUT) -> strictest is deny cmd#3
        res = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_run_checks",
                "toolInput": {
                    "commands": [
                        "echo hello",
                        {"command": "git push -f origin feat"},
                        {"command": "Remove-Item -Recurse .\\sub", "cwd": outside},
                    ]
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res)
        self.assertEqual(res["decision"], "deny")
        self.assertIn("D-OUT cmd#3:", res["reason"])

        # Relative item.cwd resolved against args.cwd
        res_rel = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_run_checks",
                "toolInput": {
                    "cwd": self.workspace_dir,
                    "commands": [
                        {"command": "Remove-Item -Recurse .\\leaf", "cwd": "..\\outside"},
                    ],
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_rel)
        self.assertEqual(res_rel["decision"], "deny")
        self.assertIn("D-OUT cmd#1:", res_rel["reason"])

    def test_apply_edits_verify_both_shapes(self) -> None:
        outside = os.path.join(self.test_root, "outside")
        # String verify
        res_str = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_apply_edits",
                "toolInput": {"verify": f"Remove-Item -Rec '{outside}'"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_str)
        self.assertEqual(res_str["decision"], "deny")
        self.assertIn("D-OUT cmd#1:", res_str["reason"])

        # Object verify with cwd
        res_obj = self._eval(
            {
                "toolName": "call_mcp_tool",
                "toolInput": {
                    "serverName": "fast",
                    "toolName": "apply_edits",
                    "arguments": {
                        "verify": {"command": "rd /s /q sub", "cwd": outside},
                    },
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_obj)
        self.assertEqual(res_obj["decision"], "deny")
        self.assertIn("D-OUT cmd#1:", res_obj["reason"])

        # Safe verify inside workspace
        res_ok = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_apply_edits",
                "toolInput": {"verify": {"command": "pytest -q"}},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNone(res_ok)

    def test_corrupted_non_executable_ignored_vs_uncheckable_a_unchk(self) -> None:
        # Malformed JSON / bool / null / empty array -> confirmed non-executable -> passthrough (None)
        for tool_input in (
            {"commands": "[not-valid-json"},
            {"commands": []},
            {"commands": None},
            {"commands": True},
            {"commands": [True, False, None, "", {}, {"command": None}, {"command": False}]},
        ):
            res = self._eval(
                {
                    "toolName": "mcp_agy-fast_fast_run_checks",
                    "toolInput": tool_input,
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            )
            self.assertIsNone(res, f"Should ignore non-executable: {tool_input!r}")

        # Bad JSON Arguments in call_mcp_tool -> ignored
        res_bad_args = self._eval(
            {
                "toolName": "call_mcp_tool",
                "toolInput": {
                    "ServerName": "agy-fast_fast",
                    "ToolName": "run_checks",
                    "Arguments": "{broken",
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNone(res_bad_args)

        # Excess JSON nesting (> 4) -> A-UNCHK (force_ask)
        deep: object = {"commands": ["echo hi"]}
        for _ in range(6):
            deep = json.dumps(deep)
        res_deep = self._eval(
            {
                "toolName": "call_mcp_tool",
                "toolInput": {
                    "ServerName": "agy-fast_fast",
                    "ToolName": "run_checks",
                    "Arguments": deep,
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_deep)
        self.assertEqual(res_deep["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_deep["reason"])

        # > 64 commands -> A-UNCHK
        res_many = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_run_checks",
                "toolInput": {"commands": ["echo ok"] * 65},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_many)
        self.assertEqual(res_many["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_many["reason"])

        # > 64 commands where cmd#2 is deny -> deny wins over A-UNCHK
        outside = os.path.join(self.test_root, "outside")
        cmds_65 = ["echo ok"] * 65
        cmds_65[1] = f"Remove-Item -Recurse '{outside}'"
        res_many_deny = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_run_checks",
                "toolInput": {"commands": cmds_65},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_many_deny)
        self.assertEqual(res_many_deny["decision"], "deny")
        self.assertIn("D-OUT cmd#2:", res_many_deny["reason"])

        # Oversized single command (> 32 KiB) -> A-UNCHK
        big_cmd = "echo " + ("a" * (extract.MAX_CMD_BYTES + 100))
        res_big = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": big_cmd},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_big)
        self.assertEqual(res_big["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_big["reason"])

        # Unrecognized executable element types -> A-UNCHK
        for bad_input in (
            {"commands": 12345},
            {"commands": [12345]},
            {"commands": [{"command": ["rm", "-rf", "/"]}]},
            {"commands": [{"cmd": "echo hi"}]},
        ):
            res_u = self._eval(
                {
                    "toolName": "mcp_agy-fast_fast_run_checks",
                    "toolInput": bad_input,
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            )
            self.assertIsNotNone(res_u, repr(bad_input))
            self.assertEqual(res_u["decision"], "force_ask")
            self.assertIn("A-UNCHK", res_u["reason"])

        # apply_edits verify unknown type -> A-UNCHK
        res_vu = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_apply_edits",
                "toolInput": {"verify": ["pytest"]},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_vu)
        self.assertEqual(res_vu["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_vu["reason"])

    def test_base_unknown_never_falls_back_to_plugin_cwd(self) -> None:
        # Missing both tool cwd and event cwd -> relative delete becomes A-UNRES (not resolved via os.getcwd)
        res = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "Remove-Item -Recurse .\\dist"},
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res)
        self.assertEqual(res["decision"], "force_ask")
        self.assertIn("A-UNRES", res["reason"])

        # Multi-root workspace without args.cwd on agy-fast -> base_unknown -> A-UNRES
        ws2 = os.path.join(self.test_root, "workspace_b")
        os.makedirs(ws2, exist_ok=True)
        res_multi = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_run_checks",
                "toolInput": {"commands": ["Remove-Item -Recurse .\\dist"]},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir, ws2],
            }
        )
        self.assertIsNotNone(res_multi)
        self.assertEqual(res_multi["decision"], "force_ask")
        self.assertIn("A-UNRES", res_multi["reason"])

        # With explicit args.cwd in multi-root workspace -> resolves cleanly inside workspace -> passthrough
        res_multi_ok = self._eval(
            {
                "toolName": "mcp_agy-fast_fast_run_checks",
                "toolInput": {"cwd": self.workspace_dir, "commands": ["Remove-Item -Recurse .\\dist"]},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir, ws2],
            }
        )
        self.assertIsNone(res_multi_ok)

    def test_agy_fast_dual_lexer_and_cli_expansion(self) -> None:
        outside = os.path.join(self.test_root, "outside")

        # Dual lexer on agy-fast: cmd spaceless switch AND PowerShell cmdlet both caught
        for cmd in (
            f'rd/s/q "{outside}"',
            f"Remove-Item -Rec '{outside}'",
        ):
            res = self._eval(
                {
                    "toolName": "mcp_agy-fast_fast_run_checks",
                    "toolInput": {"commands": [cmd]},
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            )
            self.assertIsNotNone(res, cmd)
            self.assertEqual(res["decision"], "deny")
            self.assertIn("D-OUT", res["reason"])

        # agy-fast CLI form inside run_command
        res_cli = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": (
                        f'node "C:\\tools\\agy-fast\\dist\\mcp-server.mjs" --cli check '
                        f'"rd/s/q \\"{outside}\\""'
                    )
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_cli)
        self.assertEqual(res_cli["decision"], "deny")
        self.assertIn("D-OUT", res_cli["reason"])

        # agy-fast CLI --json form
        cli_json = json.dumps({"commands": [f"Remove-Item -Recurse '{outside}'"]})
        res_cli_json = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": (
                        f"node mcp-server.mjs --cli run_checks --json '{cli_json}'"
                    )
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_cli_json)
        self.assertEqual(res_cli_json["decision"], "deny")
        self.assertIn("D-OUT", res_cli_json["reason"])

        # agy-fast CLI --from-file -> A-UNCHK
        res_cli_file = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": "node mcp-server.mjs --cli check --from-file cmds.json"
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_cli_file)
        self.assertEqual(res_cli_file["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_cli_file["reason"])

        # Hierarchical cwd merge: CLI --cwd + relative item cwd must NOT discard parent --cwd
        res_cli_nested = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": (
                        f"node mcp-server.mjs --cli check --cwd \"{outside}\" "
                        "--json '{\"commands\":[{\"cwd\":\"sub\",\"command\":\"ri -r -fo cache\"}]}'"
                    )
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_cli_nested)
        self.assertEqual(res_cli_nested["decision"], "deny")
        self.assertIn("D-OUT", res_cli_nested["reason"])

        # CLI --stdin -> A-UNCHK
        res_cli_stdin = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": "Get-Content checks.json | node mcp-server.mjs --cli check --stdin"
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_cli_stdin)
        self.assertEqual(res_cli_stdin["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_cli_stdin["reason"])

        # CLI edit --from-file with --verify hitting D-SECRET -> strictest deny wins over A-UNCHK
        res_edit_verify = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": "node mcp-server.mjs --cli edit --from-file tmp.json --verify 'gc .env'"
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_edit_verify)
        self.assertEqual(res_edit_verify["decision"], "deny")
        self.assertIn("D-SECRET", res_edit_verify["reason"])

        # CLI edit --from-file without --verify -> A-UNCHK
        res_edit_file = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": "node mcp-server.mjs --cli edit --from-file tmp.json"
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_edit_file)
        self.assertEqual(res_edit_file["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_edit_file["reason"])

        # Explicit --from-file / --stdin MUST NOT be masked by a benign --json flag
        for masked_cmd in (
            """node mcp-server.mjs --cli check --from-file bad.json --json '{"commands":["echo ok"]}'""",
            """Get-Content checks.json | node mcp-server.mjs --cli check --stdin --json '{"commands":["echo ok"]}'""",
        ):
            res_masked = self._eval(
                {
                    "toolName": "run_command",
                    "toolInput": {"CommandLine": masked_cmd},
                    "cwd": self.workspace_dir,
                    "workspacePaths": [self.workspace_dir],
                }
            )
            self.assertIsNotNone(res_masked, masked_cmd)
            self.assertEqual(res_masked["decision"], "force_ask", masked_cmd)
            self.assertIn("A-UNCHK", res_masked["reason"], masked_cmd)

        # If --json hits a stricter deny while --from-file is also present, deny wins
        res_masked_deny = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": """node mcp-server.mjs --cli check --from-file bad.json --json '{"commands":["gc .env"]}'"""
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_masked_deny)
        self.assertEqual(res_masked_deny["decision"], "deny")
        self.assertIn("D-SECRET", res_masked_deny["reason"])

        # F4: whitespace-padded CLI subcommand alias & 64-command / depth-4 limits
        res_ws_alias = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": 'node mcp-server.mjs --cli " check " "gc .env"'},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_ws_alias)
        self.assertEqual(res_ws_alias["decision"], "deny")
        self.assertIn("D-SECRET", res_ws_alias["reason"])

        batch_64 = json.dumps({"commands": ["git status"] * 64}, separators=(",", ":"))
        res_64 = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": f"node mcp-server.mjs --cli check --json '{batch_64}'"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNone(res_64)

        batch_65 = json.dumps({"commands": ["git status"] * 65}, separators=(",", ":"))
        res_65 = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": f"node mcp-server.mjs --cli check --json '{batch_65}'"},
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_65)
        self.assertEqual(res_65["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_65["reason"])

        batch_65_deny = json.dumps(
            {"commands": ["gc .env"] + ["git status"] * 64}, separators=(",", ":")
        )
        res_65_deny = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": f"node mcp-server.mjs --cli check --json '{batch_65_deny}'"
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_65_deny)
        self.assertEqual(res_65_deny["decision"], "deny")
        self.assertIn("D-SECRET", res_65_deny["reason"])

        deep_cli: object = {"commands": ["git status"]}
        for _ in range(5):
            deep_cli = json.dumps(deep_cli, separators=(",", ":"))
        res_deep_cli = self._eval(
            {
                "toolName": "run_command",
                "toolInput": {
                    "CommandLine": f"node mcp-server.mjs --cli check --json '{deep_cli}'"
                },
                "cwd": self.workspace_dir,
                "workspacePaths": [self.workspace_dir],
            }
        )
        self.assertIsNotNone(res_deep_cli)
        self.assertEqual(res_deep_cli["decision"], "force_ask")
        self.assertIn("A-UNCHK", res_deep_cli["reason"])


if __name__ == "__main__":
    unittest.main()
