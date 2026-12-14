"""Bounded recursive command extraction for PreToolUse payloads.

Hot-path safe: only imports json, ntpath, re, and agc.common.winpath.
"""

from __future__ import annotations

import json
import ntpath
import re

from agc.common import winpath

MAX_RECURSION_DEPTH = 4
MAX_COMMANDS = 64
MAX_CMD_BYTES = 32 * 1024

_AGY_FAST_SERVER_RE = re.compile(r"^(?:agy-fast_fast|agy-fast|fast)$", re.IGNORECASE)
_MCP_DIRECT_TOOL_RE = re.compile(r"^mcp_(.+)_(run_checks|apply_edits)$", re.IGNORECASE)
_ABS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


class CommandUnit:
    __slots__ = ("text", "base_cwd", "base_unknown", "origin", "index")

    def __init__(
        self,
        text: str,
        base_cwd: str | None,
        base_unknown: bool,
        origin: str,
        index: int,
    ) -> None:
        self.text = text
        self.base_cwd = base_cwd
        self.base_unknown = base_unknown
        self.origin = origin
        self.index = index


class UncheckableItem:
    __slots__ = ("index", "note", "origin")

    def __init__(self, index: int, note: str, origin: str) -> None:
        self.index = index
        self.note = note
        self.origin = origin


class ExtractResult:
    __slots__ = ("tool_name", "event_cwd", "workspace_paths", "commands", "uncheckable")

    def __init__(
        self,
        tool_name: str,
        event_cwd: str | None,
        workspace_paths: list[str],
        commands: list[CommandUnit],
        uncheckable: list[UncheckableItem],
    ) -> None:
        self.tool_name = tool_name
        self.event_cwd = event_cwd
        self.workspace_paths = workspace_paths
        self.commands = commands
        self.uncheckable = uncheckable


def _first_present(d: dict, keys: tuple[str, ...]) -> tuple[bool, object]:
    for k in keys:
        if k in d:
            return True, d[k]
    return False, None


def _first_nonempty_str(d: dict, keys: tuple[str, ...]) -> str | None:
    for k in keys:
        v = d.get(k)
        if isinstance(v, str):
            s = v.strip()
            if s:
                return s
    return None


def _extract_workspace_paths(payload: dict) -> list[str]:
    for k in ("workspacePaths", "workspace_paths", "workspaceRoots", "workspace_roots"):
        raw = payload.get(k)
        if isinstance(raw, list):
            out: list[str] = []
            for item in raw:
                if isinstance(item, str):
                    s = item.strip()
                    if s:
                        out.append(s)
            return out
    return []


def _extract_tool_and_args(payload: dict) -> tuple[str | None, bool, object]:
    """Return (tool_name, has_args, raw_args) from supported PreToolUse shapes."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        tool_call = payload.get("tool_call")
    if not isinstance(tool_call, dict):
        tool_call = None

    tool_name = _first_nonempty_str(payload, ("toolName", "tool_name", "tool"))
    if tool_name is None and tool_call is not None:
        tool_name = _first_nonempty_str(tool_call, ("toolName", "tool_name", "name", "tool"))
    if tool_name is None:
        tool_name = _first_nonempty_str(payload, ("name",))

    arg_keys = (
        "toolInput",
        "tool_input",
        "toolArguments",
        "tool_arguments",
        "arguments",
        "args",
        "input",
        "parameters",
    )
    has_args, raw_args = _first_present(payload, arg_keys)
    if (not has_args or raw_args is None) and tool_call is not None:
        tc_has, tc_args = _first_present(tool_call, arg_keys)
        if tc_has:
            has_args, raw_args = tc_has, tc_args

    return tool_name, has_args, raw_args


def _unwrap_json_str(value: object, max_depth: int) -> tuple[str, object, int]:
    """Iteratively json.loads string values up to max_depth.

    Returns (status, parsed_value, depth_used):
      - "ok": value is no longer a str
      - "empty": blank string
      - "invalid_json": malformed JSON string
      - "depth_exceeded": still a str after max_depth rounds
    """
    cur = value
    depth = 0
    while isinstance(cur, str):
        s = cur.strip()
        if not s:
            return "empty", None, depth
        if depth >= max_depth:
            return "depth_exceeded", None, depth
        try:
            cur = json.loads(s)
        except ValueError:
            return "invalid_json", None, depth
        depth += 1
    return "ok", cur, depth


def _is_abs_win_path(p: str) -> bool:
    if not p:
        return False
    return bool(_ABS_DRIVE_RE.match(p)) or winpath.is_unc(p)


def _normalize_abs_dir(raw: str | None, environ: dict[str, str]) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    expanded = winpath.expand_vars(s, environ)
    if (
        not expanded
        or winpath.has_unexpanded_vars(expanded)
        or winpath.is_drive_relative(expanded)
        or winpath.is_device_path(expanded)
    ):
        return None
    if not _is_abs_win_path(expanded):
        return None
    return winpath.normalize(expanded)


def _resolve_cwd_against(
    raw_cwd: object,
    parent_base: str | None,
    parent_unknown: bool,
    environ: dict[str, str],
) -> tuple[str | None, bool]:
    """Resolve an optional tool/item cwd relative to parent_base without touching os.getcwd()."""
    if raw_cwd is None:
        return parent_base, parent_unknown
    if not isinstance(raw_cwd, str):
        return None, True
    s = raw_cwd.strip()
    if not s:
        return parent_base, parent_unknown

    expanded = winpath.expand_vars(s, environ)
    if (
        not expanded
        or winpath.has_unexpanded_vars(expanded)
        or winpath.is_drive_relative(expanded)
        or winpath.is_device_path(expanded)
    ):
        return None, True
    if _is_abs_win_path(expanded):
        return winpath.normalize(expanded), False
    if parent_unknown or not parent_base:
        return None, True
    return winpath.normalize(ntpath.join(parent_base, expanded)), False


def _distinct_workspace_count(workspace_paths: list[str], environ: dict[str, str]) -> int:
    seen: set[tuple[str, ...]] = set()
    for wp in workspace_paths:
        norm = _normalize_abs_dir(wp, environ)
        if norm:
            comps = winpath.components(norm)
            if comps:
                seen.add(comps)
    return len(seen)


def _exceeds_cmd_bytes(text: str) -> bool:
    return len(text.encode("utf-8", "replace")) > MAX_CMD_BYTES


def _extract_run_command(
    raw_args: object,
    event_cwd_norm: str | None,
    environ: dict[str, str],
) -> tuple[list[CommandUnit], list[UncheckableItem]]:
    commands: list[CommandUnit] = []
    uncheckable: list[UncheckableItem] = []

    if raw_args is None or isinstance(raw_args, bool):
        return commands, uncheckable
    if isinstance(raw_args, str):
        status, parsed, _ = _unwrap_json_str(raw_args, MAX_RECURSION_DEPTH)
        if status in ("empty", "invalid_json"):
            return commands, uncheckable
        if status == "depth_exceeded":
            uncheckable.append(UncheckableItem(1, "nested JSON depth limit exceeded", "run_command"))
            return commands, uncheckable
        raw_args = parsed

    if raw_args is None or isinstance(raw_args, bool):
        return commands, uncheckable
    if not isinstance(raw_args, dict):
        uncheckable.append(UncheckableItem(1, "unrecognized run_command arguments type", "run_command"))
        return commands, uncheckable

    has_cmd, cmd_val = _first_present(
        raw_args, ("CommandLine", "commandLine", "command_line", "command", "cmd")
    )
    if not has_cmd or cmd_val is None or isinstance(cmd_val, bool):
        return commands, uncheckable
    if not isinstance(cmd_val, str):
        uncheckable.append(UncheckableItem(1, "non-string CommandLine cannot be inspected", "run_command"))
        return commands, uncheckable
    if not cmd_val.strip():
        return commands, uncheckable
    if _exceeds_cmd_bytes(cmd_val):
        uncheckable.append(UncheckableItem(1, "command exceeds maximum inspectable size", "run_command"))
        return commands, uncheckable

    _, model_cwd = _first_present(raw_args, ("Cwd", "cwd"))
    parent_unknown = event_cwd_norm is None
    base_cwd, base_unknown = _resolve_cwd_against(
        model_cwd, event_cwd_norm, parent_unknown, environ
    )
    commands.append(CommandUnit(cmd_val, base_cwd, base_unknown, "run_command", 1))
    return commands, uncheckable


def _extract_agy_fast_commands(
    subtool: str,
    args_dict: dict,
    event_cwd_norm: str | None,
    workspace_paths: list[str],
    environ: dict[str, str],
    remaining_depth: int,
) -> tuple[list[CommandUnit], list[UncheckableItem]]:
    commands: list[CommandUnit] = []
    uncheckable: list[UncheckableItem] = []

    _, args_cwd = _first_present(args_dict, ("cwd", "Cwd"))
    multi_root = _distinct_workspace_count(workspace_paths, environ) > 1

    # When args.cwd is absent on agy-fast: use event cwd unless multi-root makes MCP roots/list ambiguous.
    if args_cwd is None or (isinstance(args_cwd, str) and not args_cwd.strip()):
        if multi_root or event_cwd_norm is None:
            parent_base, parent_unknown = None, True
        else:
            parent_base, parent_unknown = event_cwd_norm, False
    else:
        # args_cwd provided: if absolute, resolves cleanly; if relative, needs unambiguous event_cwd.
        fallback_base = None if (multi_root or event_cwd_norm is None) else event_cwd_norm
        fallback_unknown = fallback_base is None
        parent_base, parent_unknown = _resolve_cwd_against(
            args_cwd, fallback_base, fallback_unknown, environ
        )

    if subtool == "run_checks":
        has_cmds, cmds_val = _first_present(args_dict, ("commands",))
        if not has_cmds or cmds_val is None or isinstance(cmds_val, bool):
            return commands, uncheckable

        if isinstance(cmds_val, str):
            status, parsed, _ = _unwrap_json_str(cmds_val, remaining_depth)
            if status in ("empty", "invalid_json"):
                return commands, uncheckable
            if status == "depth_exceeded":
                uncheckable.append(UncheckableItem(1, "nested commands JSON depth limit exceeded", "agy_fast"))
                return commands, uncheckable
            cmds_val = parsed

        if cmds_val is None or isinstance(cmds_val, bool):
            return commands, uncheckable
        if not isinstance(cmds_val, list):
            uncheckable.append(UncheckableItem(1, "unsupported run_checks commands type", "agy_fast"))
            return commands, uncheckable
        if len(cmds_val) == 0:
            return commands, uncheckable

        for idx, item in enumerate(cmds_val, 1):
            if idx > MAX_COMMANDS:
                uncheckable.append(
                    UncheckableItem(MAX_COMMANDS + 1, "command batch exceeds inspectable limit", "agy_fast")
                )
                break
            if item is None or isinstance(item, bool):
                continue
            if isinstance(item, str):
                if not item.strip():
                    continue
                if _exceeds_cmd_bytes(item):
                    uncheckable.append(
                        UncheckableItem(idx, "command exceeds maximum inspectable size", "agy_fast")
                    )
                    continue
                commands.append(CommandUnit(item, parent_base, parent_unknown, "agy_fast", idx))
            elif isinstance(item, dict):
                if not item:
                    continue
                has_c, cmd_val = _first_present(item, ("command",))
                if not has_c:
                    uncheckable.append(
                        UncheckableItem(idx, "run_checks command object missing command string", "agy_fast")
                    )
                    continue
                if cmd_val is None or isinstance(cmd_val, bool):
                    continue
                if not isinstance(cmd_val, str):
                    uncheckable.append(
                        UncheckableItem(idx, "non-string command inside run_checks item", "agy_fast")
                    )
                    continue
                if not cmd_val.strip():
                    continue
                if _exceeds_cmd_bytes(cmd_val):
                    uncheckable.append(
                        UncheckableItem(idx, "command exceeds maximum inspectable size", "agy_fast")
                    )
                    continue
                _, item_cwd = _first_present(item, ("cwd", "Cwd"))
                item_base, item_unknown = _resolve_cwd_against(
                    item_cwd, parent_base, parent_unknown, environ
                )
                commands.append(CommandUnit(cmd_val, item_base, item_unknown, "agy_fast", idx))
            else:
                uncheckable.append(
                    UncheckableItem(idx, "unsupported run_checks element type", "agy_fast")
                )
        return commands, uncheckable

    if subtool == "apply_edits":
        has_v, verify_val = _first_present(args_dict, ("verify",))
        if not has_v or verify_val is None or isinstance(verify_val, bool):
            return commands, uncheckable
        if isinstance(verify_val, str):
            if not verify_val.strip():
                return commands, uncheckable
            if _exceeds_cmd_bytes(verify_val):
                uncheckable.append(
                    UncheckableItem(1, "verify command exceeds maximum inspectable size", "agy_fast")
                )
                return commands, uncheckable
            commands.append(CommandUnit(verify_val, parent_base, parent_unknown, "agy_fast", 1))
            return commands, uncheckable
        if isinstance(verify_val, dict):
            if not verify_val:
                return commands, uncheckable
            has_c, cmd_val = _first_present(verify_val, ("command",))
            if not has_c:
                uncheckable.append(
                    UncheckableItem(1, "apply_edits verify object missing command string", "agy_fast")
                )
                return commands, uncheckable
            if cmd_val is None or isinstance(cmd_val, bool):
                return commands, uncheckable
            if not isinstance(cmd_val, str):
                uncheckable.append(
                    UncheckableItem(1, "non-string command inside apply_edits verify", "agy_fast")
                )
                return commands, uncheckable
            if not cmd_val.strip():
                return commands, uncheckable
            if _exceeds_cmd_bytes(cmd_val):
                uncheckable.append(
                    UncheckableItem(1, "verify command exceeds maximum inspectable size", "agy_fast")
                )
                return commands, uncheckable
            _, v_cwd = _first_present(verify_val, ("cwd", "Cwd"))
            v_base, v_unknown = _resolve_cwd_against(
                v_cwd, parent_base, parent_unknown, environ
            )
            commands.append(CommandUnit(cmd_val, v_base, v_unknown, "agy_fast", 1))
            return commands, uncheckable

        uncheckable.append(
            UncheckableItem(1, "unsupported apply_edits verify type", "agy_fast")
        )
        return commands, uncheckable

    return commands, uncheckable


def extract_commands(payload: dict, environ: dict[str, str]) -> ExtractResult:
    """Extract executable CommandUnits and uncheckable items from a PreToolUse event dict."""
    event_cwd_raw = _first_nonempty_str(
        payload, ("cwd", "Cwd", "workingDirectory", "working_directory")
    )
    event_cwd_norm = _normalize_abs_dir(event_cwd_raw, environ)
    workspace_paths = _extract_workspace_paths(payload)

    tool_name, has_args, raw_args = _extract_tool_and_args(payload)
    if not tool_name:
        return ExtractResult("", event_cwd_norm, workspace_paths, [], [])

    tlow = tool_name.lower()

    # 1. Native run_command
    if tlow == "run_command":
        if not has_args:
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
        cmds, unchk = _extract_run_command(raw_args, event_cwd_norm, environ)
        return ExtractResult(tool_name, event_cwd_norm, workspace_paths, cmds, unchk)

    # 2. Lazy MCP wrapper: call_mcp_tool / mcp_tool
    if tlow in ("call_mcp_tool", "mcp_tool"):
        if not has_args or raw_args is None or isinstance(raw_args, bool):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
        used_depth = 0
        outer = raw_args
        if isinstance(outer, str):
            status, parsed, used_depth = _unwrap_json_str(outer, MAX_RECURSION_DEPTH)
            if status != "ok":
                return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
            outer = parsed
        if not isinstance(outer, dict):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])

        server_name = _first_nonempty_str(
            outer, ("ServerName", "serverName", "server_name", "server")
        )
        inner_tool = _first_nonempty_str(
            outer, ("ToolName", "toolName", "tool_name", "tool", "name")
        )
        if not server_name or not inner_tool:
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
        if not _AGY_FAST_SERVER_RE.match(server_name):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
        subtool = inner_tool.lower()
        if subtool not in ("run_checks", "apply_edits"):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])

        has_inner, inner_raw = _first_present(
            outer, ("Arguments", "arguments", "args", "input")
        )
        if not has_inner or inner_raw is None or isinstance(inner_raw, bool):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])

        rem_depth = MAX_RECURSION_DEPTH - used_depth
        inner = inner_raw
        if isinstance(inner, str):
            status, parsed, d2 = _unwrap_json_str(inner, rem_depth)
            if status in ("empty", "invalid_json"):
                return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
            if status == "depth_exceeded":
                return ExtractResult(
                    tool_name,
                    event_cwd_norm,
                    workspace_paths,
                    [],
                    [UncheckableItem(1, "MCP Arguments JSON nesting exceeds limit", "agy_fast")],
                )
            inner = parsed
            rem_depth -= d2

        if inner is None or isinstance(inner, bool):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
        if not isinstance(inner, dict):
            return ExtractResult(
                tool_name,
                event_cwd_norm,
                workspace_paths,
                [],
                [UncheckableItem(1, "MCP Arguments resolved to non-object type", "agy_fast")],
            )

        cmds, unchk = _extract_agy_fast_commands(
            subtool, inner, event_cwd_norm, workspace_paths, environ, max(rem_depth, 0)
        )
        return ExtractResult(tool_name, event_cwd_norm, workspace_paths, cmds, unchk)

    # 3. Eager MCP tool: mcp_<server>_(run_checks|apply_edits)
    m = _MCP_DIRECT_TOOL_RE.match(tool_name)
    if m:
        server_seg = m.group(1)
        subtool = m.group(2).lower()
        if not _AGY_FAST_SERVER_RE.match(server_seg):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
        if not has_args or raw_args is None or isinstance(raw_args, bool):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])

        rem_depth = MAX_RECURSION_DEPTH
        inner = raw_args
        if isinstance(inner, str):
            status, parsed, used = _unwrap_json_str(inner, rem_depth)
            if status in ("empty", "invalid_json"):
                return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
            if status == "depth_exceeded":
                return ExtractResult(
                    tool_name,
                    event_cwd_norm,
                    workspace_paths,
                    [],
                    [UncheckableItem(1, "MCP tool input JSON nesting exceeds limit", "agy_fast")],
                )
            inner = parsed
            rem_depth -= used

        if inner is None or isinstance(inner, bool):
            return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
        if not isinstance(inner, dict):
            return ExtractResult(
                tool_name,
                event_cwd_norm,
                workspace_paths,
                [],
                [UncheckableItem(1, "MCP tool input resolved to non-object type", "agy_fast")],
            )

        cmds, unchk = _extract_agy_fast_commands(
            subtool, inner, event_cwd_norm, workspace_paths, environ, max(rem_depth, 0)
        )
        return ExtractResult(tool_name, event_cwd_norm, workspace_paths, cmds, unchk)

    # Unknown tool -> passthrough
    return ExtractResult(tool_name, event_cwd_norm, workspace_paths, [], [])
