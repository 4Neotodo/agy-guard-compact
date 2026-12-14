"""PreToolUse deterministic guardrail engine.

Hot-path safe: only imports json and os at top level; extract, lexer, rule modules,
paths, and agc.common.{env,failopen} are lazily imported only when needed.
"""

from __future__ import annotations

import json
import os

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_MAX_CMD_BYTES = 32 * 1024
_SAFE_NAME_RE = None

_DECISION_RANK = {
    "deny": 2,
    "force_ask": 1,
}

_RULE_RANK = {
    "D-CRIT": 100,
    "D-DISK": 95,
    "D-OUT": 90,
    "D-SECRET": 85,
    "A-ROOT": 50,
    "A-UNRES": 45,
    "A-UNCHK": 40,
    "A-PUSHF": 35,
    "A-PUSHM": 30,
    "A-GITD": 25,
    "A-SQL": 20,
    "A-DOCK": 15,
    "A-TRIP": 5,
}

_UNCHK_NOTE = "executable tool payload or encoded command could not be fully inspected"

_DELETE_TRIGGER_CMDS = frozenset(
    {"remove-item", "ri", "rm", "rmdir", "rd", "del", "erase", "robocopy"}
)
_GIT_DANGEROUS_SUBCMDS = frozenset({"push", "reset", "clean", "checkout", "restore"})

_VCS_SQL_TRIGGER_CMDS = frozenset(
    {
        "format-volume",
        "clear-disk",
        "initialize-disk",
        "diskpart",
        "format",
        "git",
        "docker",
        "docker-compose",
        "psql",
        "mysql",
        "mariadb",
        "sqlite3",
        "sqlite",
        "sqlcmd",
        "duckdb",
        "mongosh",
        "clickhouse",
        "clickhouse-client",
        "invoke-sqlcmd",
    }
)
_SECRET_TRIGGER_CMDS = frozenset(
    {
        "cat",
        "type",
        "gc",
        "get-content",
        "more",
        "less",
        "head",
        "tail",
        "nl",
        "bat",
        "strings",
        "format-hex",
        "fhx",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ripgrep",
        "findstr",
        "find",
        "sls",
        "select-string",
        "sed",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "certutil",
        "copy-item",
        "cp",
        "cpi",
        "copy",
    }
)
_SAFE_SIMPLE_FAST_CMDS = frozenset(
    {
        "pwd",
        "get-location",
        "whoami",
        "hostname",
        "get-date",
        "ls",
        "dir",
        "gci",
        "get-childitem",
        "echo",
        "write-output",
        "write-host",
    }
)
_SAFE_GIT_FAST_SUBCMDS = frozenset(
    {
        "status",
        "log",
        "diff",
        "show",
        "branch",
        "rev-parse",
        "rev-list",
        "describe",
        "shortlog",
        "ls-files",
        "version",
        "help",
    }
)
_UNSAFE_FAST_CHARS = frozenset(";|&<>(){}`$%^\r\n'\"=:@#[]~,!")


def _is_provably_safe_simple_ps_command(cmd_text: str) -> bool:
    """Return True iff cmd_text is an explicitly whitelisted single simple ASCII command.

    Rejects all control keywords, wrappers, operators, quotes, grouping, comments, backticks,
    and any non-ASCII / Unicode characters (curly quotes, Unicode dashes, NBSP, etc.).
    """
    if not cmd_text:
        return True
    for ch in cmd_text:
        o = ord(ch)
        if not ((32 <= o <= 126) or o == 9):
            return False
        if ch in _UNSAFE_FAST_CHARS:
            return False
    s = cmd_text.strip()
    if not s:
        return True
    parts = s.split()
    if not parts:
        return True
    raw0 = parts[0]
    if "/" in raw0 or "\\" in raw0:
        return False
    low = raw0.lower()
    if low.endswith(".exe") and len(low) > 4:
        low = low[:-4]
    if "." in low:
        return False
    if low in _SAFE_SIMPLE_FAST_CMDS:
        return True
    if low == "git":
        if len(parts) == 1:
            return True
        arg1 = parts[1]
        if not arg1.startswith("-") and arg1.lower() in _SAFE_GIT_FAST_SUBCMDS:
            return True
    return False


def _try_fast_passthrough(payload: dict) -> bool:
    """Return True if payload is a provably-safe run_command or non-guarded tool."""
    tool_name = payload.get("toolName") or payload.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        return False
    tlow = tool_name.strip().lower()
    if tlow != "run_command":
        return False
    raw_args = payload.get("toolInput")
    if raw_args is None:
        raw_args = payload.get("tool_input")
    if not isinstance(raw_args, dict):
        return False
    cmd_val = None
    for k in ("CommandLine", "commandLine", "command_line", "command", "cmd"):
        if k in raw_args:
            cmd_val = raw_args[k]
            break
    if not isinstance(cmd_val, str):
        return False
    if len(cmd_val.encode("utf-8", "replace")) > _MAX_CMD_BYTES:
        return False
    return _is_provably_safe_simple_ps_command(cmd_val)


def _sanitize_key(k: object) -> str:
    global _SAFE_NAME_RE
    if _SAFE_NAME_RE is None:
        import re

        _SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.:-]")
    s = str(k)[:64]
    return _SAFE_NAME_RE.sub("_", s)


def _schema_summary(obj: object) -> dict[str, str]:
    if not isinstance(obj, dict):
        return {}
    out: dict[str, str] = {}
    for idx, (k, v) in enumerate(obj.items()):
        if idx >= 32:
            break
        out[_sanitize_key(k)] = type(v).__name__
    return out


def _maybe_log_debug_payload(payload: dict, tool_name: str, environ: dict[str, str]) -> None:
    """Append whitelisted tool name, key names, and value types (never values) if configured."""
    raw_log = environ.get("AGC_DEBUG_PAYLOAD_LOG")
    log_path = raw_log.strip() if isinstance(raw_log, str) else ""
    if not log_path:
        return
    from agc.common import env as agc_env

    try:
        agc_env.assert_not_real_root(log_path, environ)
    except RuntimeError:
        return

    safe_tool = _sanitize_key((tool_name or "")[:80])
    arg_obj: object = None
    for k in ("toolInput", "tool_input", "arguments", "args", "input"):
        if k in payload:
            arg_obj = payload[k]
            break
    if arg_obj is None:
        tc = payload.get("toolCall") or payload.get("tool_call")
        if isinstance(tc, dict):
            for k in ("arguments", "args", "input", "toolInput", "tool_input"):
                if k in tc:
                    arg_obj = tc[k]
                    break

    record = {
        "tool": safe_tool,
        "topKeys": _schema_summary(payload),
        "argType": type(arg_obj).__name__,
        "argKeys": _schema_summary(arg_obj),
    }
    try:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
    except OSError:
        pass


def _is_stricter(
    cand: tuple[str, str, int, str],
    best: tuple[str, str, int, str] | None,
) -> bool:
    if best is None:
        return True
    cd = _DECISION_RANK.get(cand[0], 0)
    bd = _DECISION_RANK.get(best[0], 0)
    if cd != bd:
        return cd > bd
    cr = _RULE_RANK.get(cand[1], 0)
    br = _RULE_RANK.get(best[1], 0)
    if cr != br:
        return cr > br
    return cand[2] < best[2]


def _pick_best(
    best: tuple[str, str, int, str] | None,
    cand: tuple[str, str, int, str] | None,
) -> tuple[str, str, int, str] | None:
    if cand is None:
        return best
    if _is_stricter(cand, best):
        return cand
    return best


def _evaluate_unit(
    unit,
    extracted,
    safe_roots_cache: list[list[str] | None],
    environ: dict[str, str],
) -> tuple[str, str, int, str] | None:
    if unit.origin == "run_command" and _is_provably_safe_simple_ps_command(unit.text):
        return None
    from agc.guard import lexer

    shells = ("ps", "cmd") if unit.origin == "agy_fast" else ("ps",)
    best: tuple[str, str, int, str] | None = None
    plans: list[lexer.ExpandedPlan] = []

    for sh in shells:
        plan = lexer.expand_command(unit.text, shell=sh)
        plans.append(plan)

        if plan.uncheckable_notes:
            best = _pick_best(best, ("force_ask", "A-UNCHK", unit.index, _UNCHK_NOTE))

        need_delete = plan.depth_exceeded_delete or bool(plan.inline_deletes)
        need_vcs_sql = False
        need_secret = False

        for seg in plan.segments:
            if seg.redirs_in:
                need_secret = True
            if not seg.tokens:
                continue
            cname = lexer.normalize_cmd_name(seg.tokens[0].value)
            if cname in _DELETE_TRIGGER_CMDS:
                need_delete = True
            if cname in _VCS_SQL_TRIGGER_CMDS:
                if cname == "git":
                    if len(seg.tokens) >= 2:
                        arg1 = seg.tokens[1].value
                        if arg1.startswith("-") or arg1.lower() in _GIT_DANGEROUS_SUBCMDS:
                            need_vcs_sql = True
                else:
                    need_vcs_sql = True
            if cname in _SECRET_TRIGGER_CMDS:
                need_secret = True

        if not need_secret:
            for raw_text, rsh, _ in plan.raw_texts:
                if rsh == "ps" and ("::" in raw_text or "${" in raw_text):
                    need_secret = True
                    break

        if need_delete:
            from agc.guard import paths, rules_delete

            if safe_roots_cache[0] is None:
                safe_roots_cache[0] = paths.compute_safe_roots(
                    extracted.workspace_paths,
                    extracted.event_cwd,
                    environ,
                )
            del_hit = rules_delete.evaluate(
                plan,
                unit_base=unit.base_cwd,
                unit_unknown=unit.base_unknown,
                safe_roots=safe_roots_cache[0],
                environ=environ,
            )
            if del_hit is not None:
                best = _pick_best(best, (del_hit[0], del_hit[1], unit.index, del_hit[2]))

        if need_vcs_sql:
            from agc.guard import rules_vcs_sql

            vcs_hit = rules_vcs_sql.evaluate(plan)
            if vcs_hit is not None:
                best = _pick_best(best, (vcs_hit[0], vcs_hit[1], unit.index, vcs_hit[2]))

        if need_secret:
            from agc.guard import rules_secret

            sec_hit = rules_secret.evaluate(plan, unit_base=unit.base_cwd, environ=environ)
            if sec_hit is not None:
                best = _pick_best(best, (sec_hit[0], sec_hit[1], unit.index, sec_hit[2]))

    # Conservative fallback tripwire (A-TRIP): ONLY runs when exact analysis returned None (0 bytes).
    if best is None:
        from agc.guard import tripwire

        trip_hit = tripwire.evaluate_plans(plans, unit.text)
        if trip_hit is not None:
            best = _pick_best(best, (trip_hit[0], trip_hit[1], unit.index, trip_hit[2]))

    return best


def _evaluate_payload(payload: dict, environ: dict[str, str]) -> str | None:
    from agc.common import failopen
    from agc.guard import extract

    extracted = extract.extract_commands(payload, environ)
    _maybe_log_debug_payload(payload, extracted.tool_name, environ)

    if not extracted.commands and not extracted.uncheckable:
        return failopen.emit_pretool_passthrough()

    safe_roots_cache: list[list[str] | None] = [None]
    best: tuple[str, str, int, str] | None = None

    for item in extracted.uncheckable:
        best = _pick_best(best, ("force_ask", "A-UNCHK", item.index, _UNCHK_NOTE))

    for unit in extracted.commands:
        hit = _evaluate_unit(unit, extracted, safe_roots_cache, environ)
        best = _pick_best(best, hit)

    if best is None:
        return failopen.emit_pretool_passthrough()

    return failopen.emit_pretool_decision(best[0], best[1], best[2], best[3])


def main(stdin_text: str, environ: dict[str, str] | None = None) -> str | None:
    """Evaluate a PreToolUse JSON event string.

    Returns None for 0-byte passthrough (non-hit, disabled, invalid input, or error),
    or a single-line JSON decision payload for deny/force_ask.
    """
    try:
        env = dict(os.environ) if environ is None else environ
        raw_dis = env.get("AGC_DISABLE_GUARD")
        if isinstance(raw_dis, str) and raw_dis.strip().lower() in _TRUTHY:
            return None

        if not isinstance(stdin_text, str) or not stdin_text.strip():
            return None

        try:
            payload = json.loads(stdin_text)
        except ValueError:
            return None

        if not isinstance(payload, dict):
            return None

        raw_log = env.get("AGC_DEBUG_PAYLOAD_LOG")
        if not (isinstance(raw_log, str) and raw_log.strip()) and _try_fast_passthrough(payload):
            return None

        return _evaluate_payload(payload, env)
    except Exception:
        return None
