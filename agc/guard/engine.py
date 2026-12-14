"""PreToolUse deterministic guardrail engine.

Hot-path safe: only imports _json.scanstring and os at top level; json, re, extract,
lexer, rule modules, paths, tripwire, and agc.common.{env,failopen} are lazily imported
only when needed.
"""

from _json import scanstring as _scanstring
import os

_PARSE_FALLBACK = object()
_WS_CHARS = frozenset(" \t\r\n")
_NUM_START = frozenset("-0123456789")
_DIGITS = frozenset("0123456789")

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
        "osql",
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
_SAFE_ZERO_ARG_FAST_CMDS = frozenset(
    {
        "pwd",
        "get-location",
        "whoami",
        "hostname",
        "get-date",
    }
)
_SAFE_LIST_FAST_CMDS = frozenset(
    {
        "ls",
        "dir",
        "gci",
        "get-childitem",
    }
)
_SAFE_LIST_FAST_BOOL_FLAGS = frozenset(
    {
        "-a",
        "-l",
        "-la",
        "-al",
        "-lh",
        "-1",
        "-r",
        "-t",
        "-name",
        "-force",
        "-file",
        "-directory",
        "-recurse",
        "-hidden",
    }
)
_SAFE_LIST_FAST_VAL_FLAGS = frozenset({"-path", "-literalpath", "-depth", "-filter"})
_SAFE_PRINT_FAST_CMDS = frozenset(
    {
        "echo",
        "write-output",
        "write-host",
    }
)
_FAST_PRINT_FORBIDDEN_WORDS = (
    _DELETE_TRIGGER_CMDS
    | _VCS_SQL_TRIGGER_CMDS
    | _SECRET_TRIGGER_CMDS
    | frozenset({"drop", "truncate", "reset", "clean", "push", "rm", "ri", "gc", "cat", "type"})
)
# Per-subcommand closed read-only fast-path flags: (short_bool_chars, short_val_chars, long_bool, long_val)
_SAFE_GIT_FAST_SPECS = {
    "status": (
        frozenset("sbuzv"),
        frozenset(),
        frozenset(
            {
                "--short",
                "--branch",
                "--porcelain",
                "--ignored",
                "--long",
                "--verbose",
                "--show-stash",
                "--no-renames",
                "--renames",
                "--ahead-behind",
                "--no-ahead-behind",
                "--no-column",
                "--column",
            }
        ),
        frozenset({"--untracked-files"}),
    ),
    "log": (
        frozenset("puv"),
        frozenset("n"),
        frozenset(
            {
                "--oneline",
                "--stat",
                "--numstat",
                "--shortstat",
                "--name-only",
                "--name-status",
                "--graph",
                "--decorate",
                "--no-decorate",
                "--all",
                "--merges",
                "--no-merges",
                "--first-parent",
                "--reverse",
                "--patch",
                "--no-patch",
                "--abbrev-commit",
                "--no-abbrev-commit",
                "--follow",
                "--color",
                "--no-color",
            }
        ),
        frozenset(
            {
                "--max-count",
                "--since",
                "--after",
                "--until",
                "--before",
                "--author",
                "--grep",
                "--format",
                "--pretty",
                "--date",
                "--skip",
            }
        ),
    ),
    "diff": (
        frozenset("wbu"),
        frozenset("U"),
        frozenset(
            {
                "--stat",
                "--numstat",
                "--shortstat",
                "--name-only",
                "--name-status",
                "--cached",
                "--staged",
                "--no-patch",
                "--patch",
                "--raw",
                "--summary",
                "--check",
                "--color",
                "--no-color",
                "--word-diff",
                "--ignore-all-space",
                "--ignore-space-change",
                "--no-ext-diff",
                "--no-textconv",
            }
        ),
        frozenset(
            {
                "--unified",
                "--diff-filter",
                "--relative",
                "--src-prefix",
                "--dst-prefix",
                "--inter-hunk-context",
            }
        ),
    ),
    "show": (
        frozenset("s"),
        frozenset(),
        frozenset(
            {
                "--stat",
                "--numstat",
                "--shortstat",
                "--name-only",
                "--name-status",
                "--oneline",
                "--no-patch",
                "--patch",
                "--raw",
                "--color",
                "--no-color",
            }
        ),
        frozenset({"--format", "--pretty", "--date"}),
    ),
    "branch": (
        frozenset("arv"),
        frozenset(),
        frozenset(
            {
                "--all",
                "--remotes",
                "--verbose",
                "--list",
                "--show-current",
                "--merged",
                "--no-merged",
                "--color",
                "--no-color",
                "--no-column",
                "--column",
            }
        ),
        frozenset({"--contains", "--no-contains", "--sort", "--points-at"}),
    ),
    "rev-parse": (
        frozenset(),
        frozenset(),
        frozenset(
            {
                "--short",
                "--verify",
                "--abbrev-ref",
                "--show-toplevel",
                "--show-prefix",
                "--show-cdup",
                "--git-dir",
                "--git-common-dir",
                "--is-inside-work-tree",
                "--is-bare-repository",
                "--symbolic-full-name",
                "--quiet",
            }
        ),
        frozenset(),
    ),
    "rev-list": (
        frozenset(),
        frozenset("n"),
        frozenset(
            {
                "--count",
                "--all",
                "--branches",
                "--tags",
                "--remotes",
                "--first-parent",
                "--reverse",
                "--merges",
                "--no-merges",
                "--left-right",
            }
        ),
        frozenset({"--max-count", "--since", "--until", "--skip"}),
    ),
    "describe": (
        frozenset(),
        frozenset(),
        frozenset(
            {
                "--tags",
                "--all",
                "--always",
                "--long",
                "--dirty",
                "--exact-match",
                "--abbrev",
            }
        ),
        frozenset({"--match", "--exclude", "--candidates"}),
    ),
    "shortlog": (
        frozenset("sne"),
        frozenset(),
        frozenset({"--summary", "--numbered", "--email", "--all", "--no-merges"}),
        frozenset(),
    ),
    "ls-files": (
        frozenset("cdmokz"),
        frozenset(),
        frozenset(
            {
                "--cached",
                "--deleted",
                "--modified",
                "--others",
                "--ignored",
                "--stage",
                "--unmerged",
                "--killed",
                "--exclude-standard",
                "--full-name",
                "--error-unmatch",
            }
        ),
        frozenset(),
    ),
    "version": (frozenset(), frozenset(), frozenset({"--build-options"}), frozenset()),
    "help": (frozenset(), frozenset(), frozenset(), frozenset()),
}
_SAFE_GIT_FAST_SUBCMDS = frozenset(_SAFE_GIT_FAST_SPECS.keys())
_FAST_GIT_FORBIDDEN_POSITIONALS = frozenset(
    {"reset", "clean", "push", "checkout", "restore", "rm", "filter-branch", "gc", "prune"}
)
_UNSAFE_FAST_CHARS = frozenset(";|&<>(){}`$%^\r\n'\"=:@#[]!,")


def _validate_fast_git_args(subcmd, rest):
    """Validate EVERY token after `git <subcmd>` against a closed read-only flag table."""
    spec = _SAFE_GIT_FAST_SPECS.get(subcmd)
    if spec is None:
        return False
    short_bool, short_val, long_bool, long_val = spec
    i = 0
    n = len(rest)
    while i < n:
        tok = rest[i]
        tl = tok.lower()
        if tok == "--":
            return False
        if tok.startswith("--"):
            if tl in long_bool:
                i += 1
                continue
            if tl in long_val:
                if i + 1 >= n or rest[i + 1].startswith("-"):
                    return False
                i += 2
                continue
            return False
        if tok.startswith("-") and len(tok) > 1:
            body = tok[1:]
            # Numeric count shorthand (e.g. git log -10, git rev-list -5)
            if subcmd in ("log", "rev-list") and body.isdigit():
                i += 1
                continue
            j = 0
            consumed_next = False
            while j < len(body):
                ch = body[j]
                if ch in short_val:
                    if j + 1 < len(body):
                        # Attached value (e.g. -n10, -U3)
                        if not body[j + 1 :].isalnum():
                            return False
                        break
                    if i + 1 >= n or rest[i + 1].startswith("-"):
                        return False
                    consumed_next = True
                    break
                if ch in short_bool:
                    j += 1
                    continue
                return False
            i += 2 if consumed_next else 1
            continue
        # Positional argument (e.g. HEAD~1, branch name, path): forbid leading '~' and destructive subcmd words
        if tok.startswith("~") or tl in _FAST_GIT_FORBIDDEN_POSITIONALS:
            return False
        i += 1
    return True


def _is_provably_safe_simple_ps_command(cmd_text):
    """Return True iff cmd_text is an explicitly whitelisted single simple ASCII command.

    Validates EVERY token in the command (never just the first 1-2 words). Rejects all control
    keywords, wrappers, operators, quotes, grouping, comments, backticks, unknown flags, and
    any non-ASCII / Unicode characters (curly quotes, Unicode dashes, NBSP, etc.).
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
    if "/" in raw0 or "\\" in raw0 or "~" in raw0:
        return False
    low = raw0.lower()
    if low.endswith(".exe") and len(low) > 4:
        low = low[:-4]
    if "." in low:
        return False
    if low in _SAFE_ZERO_ARG_FAST_CMDS:
        return len(parts) == 1
    if low in _SAFE_LIST_FAST_CMDS:
        i = 1
        n = len(parts)
        while i < n:
            tok = parts[i]
            if "~" in tok:
                return False
            tl = tok.lower()
            if tok.startswith("-"):
                if tl in _SAFE_LIST_FAST_BOOL_FLAGS:
                    i += 1
                    continue
                if tl in _SAFE_LIST_FAST_VAL_FLAGS:
                    if i + 1 >= n or parts[i + 1].startswith("-") or "~" in parts[i + 1]:
                        return False
                    i += 2
                    continue
                return False
            i += 1
        return True
    if low in _SAFE_PRINT_FAST_CMDS:
        for tok in parts[1:]:
            if "~" in tok:
                return False
            tl = tok.lower()
            if tl in _FAST_PRINT_FORBIDDEN_WORDS:
                return False
        return True
    if low == "git":
        if len(parts) == 1:
            return True
        arg1 = parts[1]
        if arg1.startswith("-") or "~" in arg1:
            return False
        sub = arg1.lower()
        if sub not in _SAFE_GIT_FAST_SUBCMDS:
            return False
        return _validate_fast_git_args(sub, parts[2:])
    return False


def _fast_parse_json_object(s):
    """Minimal zero-re RFC-8259 JSON object parser using C `_json.scanstring`.

    Returns a dict for simple well-formed JSON objects without importing `json`/`re`,
    or `_PARSE_FALLBACK` on complex/malformed/non-object input so caller lazily
    falls back to `json.loads`.
    """
    n = len(s)
    if n == 0 or n > 65536:
        return _PARSE_FALLBACK
    ws = _WS_CHARS
    i = 0
    while i < n and s[i] in ws:
        i += 1
    if i >= n or s[i] != "{":
        return _PARSE_FALLBACK

    def _skip_ws(pos):
        while pos < n and s[pos] in ws:
            pos += 1
        return pos

    def _parse_val(pos, depth):
        if depth > 16 or pos >= n:
            return _PARSE_FALLBACK, pos
        ch = s[pos]
        if ch == '"':
            try:
                return _scanstring(s, pos + 1, True)
            except ValueError:
                return _PARSE_FALLBACK, pos
        if ch == "{":
            return _parse_obj(pos, depth + 1)
        if ch == "[":
            return _parse_arr(pos, depth + 1)
        if ch == "t":
            if s[pos : pos + 4] == "true":
                return True, pos + 4
            return _PARSE_FALLBACK, pos
        if ch == "f":
            if s[pos : pos + 5] == "false":
                return False, pos + 5
            return _PARSE_FALLBACK, pos
        if ch == "n":
            if s[pos : pos + 4] == "null":
                return None, pos + 4
            return _PARSE_FALLBACK, pos
        if ch in _NUM_START:
            start = pos
            if ch == "-":
                pos += 1
                if pos >= n or s[pos] not in _DIGITS:
                    return _PARSE_FALLBACK, pos
            if s[pos] == "0":
                pos += 1
            else:
                while pos < n and s[pos] in _DIGITS:
                    pos += 1
            is_float = False
            if pos < n and s[pos] == ".":
                is_float = True
                pos += 1
                if pos >= n or s[pos] not in _DIGITS:
                    return _PARSE_FALLBACK, pos
                while pos < n and s[pos] in _DIGITS:
                    pos += 1
            if pos < n and s[pos] in ("e", "E"):
                is_float = True
                pos += 1
                if pos < n and s[pos] in ("+", "-"):
                    pos += 1
                if pos >= n or s[pos] not in _DIGITS:
                    return _PARSE_FALLBACK, pos
                while pos < n and s[pos] in _DIGITS:
                    pos += 1
            num_str = s[start:pos]
            try:
                return (float(num_str) if is_float else int(num_str)), pos
            except ValueError:
                return _PARSE_FALLBACK, pos
        return _PARSE_FALLBACK, pos

    def _parse_arr(pos, depth):
        pos = _skip_ws(pos + 1)
        out = []
        if pos < n and s[pos] == "]":
            return out, pos + 1
        while True:
            val, pos = _parse_val(pos, depth)
            if val is _PARSE_FALLBACK:
                return _PARSE_FALLBACK, pos
            out.append(val)
            pos = _skip_ws(pos)
            if pos >= n:
                return _PARSE_FALLBACK, pos
            ch = s[pos]
            if ch == "]":
                return out, pos + 1
            if ch != ",":
                return _PARSE_FALLBACK, pos
            pos = _skip_ws(pos + 1)

    def _parse_obj(pos, depth):
        pos = _skip_ws(pos + 1)
        out = {}
        if pos < n and s[pos] == "}":
            return out, pos + 1
        while True:
            if pos >= n or s[pos] != '"':
                return _PARSE_FALLBACK, pos
            try:
                key, pos = _scanstring(s, pos + 1, True)
            except ValueError:
                return _PARSE_FALLBACK, pos
            pos = _skip_ws(pos)
            if pos >= n or s[pos] != ":":
                return _PARSE_FALLBACK, pos
            pos = _skip_ws(pos + 1)
            val, pos = _parse_val(pos, depth)
            if val is _PARSE_FALLBACK:
                return _PARSE_FALLBACK, pos
            out[key] = val
            pos = _skip_ws(pos)
            if pos >= n:
                return _PARSE_FALLBACK, pos
            ch = s[pos]
            if ch == "}":
                return out, pos + 1
            if ch != ",":
                return _PARSE_FALLBACK, pos
            pos = _skip_ws(pos + 1)

    obj, end_pos = _parse_obj(i, 1)
    if obj is _PARSE_FALLBACK:
        return _PARSE_FALLBACK
    end_pos = _skip_ws(end_pos)
    if end_pos != n:
        return _PARSE_FALLBACK
    return obj


def _try_fast_passthrough(payload):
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


def _sanitize_key(k):
    global _SAFE_NAME_RE
    if _SAFE_NAME_RE is None:
        import re

        _SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.:-]")
    s = str(k)[:64]
    return _SAFE_NAME_RE.sub("_", s)


def _schema_summary(obj):
    if not isinstance(obj, dict):
        return {}
    out = {}
    for idx, (k, v) in enumerate(obj.items()):
        if idx >= 32:
            break
        out[_sanitize_key(k)] = type(v).__name__
    return out


def _maybe_log_debug_payload(payload, tool_name, environ):
    """Append whitelisted tool name, key names, and value types (never values) if configured."""
    raw_log = environ.get("AGC_DEBUG_PAYLOAD_LOG")
    log_path = raw_log.strip() if isinstance(raw_log, str) else ""
    if not log_path:
        return
    import json
    from agc.common import env as agc_env

    try:
        agc_env.assert_not_real_root(log_path, environ)
    except RuntimeError:
        return

    safe_tool = _sanitize_key((tool_name or "")[:80])
    arg_obj = None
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


def _is_stricter(cand, best):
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


def _pick_best(best, cand):
    if cand is None:
        return best
    if _is_stricter(cand, best):
        return cand
    return best


def _evaluate_unit(unit, extracted, safe_roots_cache, environ):
    if unit.origin == "run_command" and _is_provably_safe_simple_ps_command(unit.text):
        return None
    from agc.guard import lexer

    shells = ("ps", "cmd") if unit.origin == "agy_fast" else ("ps",)
    best = None
    plans = []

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


def _evaluate_payload(payload, environ):
    from agc.common import failopen
    from agc.guard import extract

    extracted = extract.extract_commands(payload, environ)
    _maybe_log_debug_payload(payload, extracted.tool_name, environ)

    if not extracted.commands and not extracted.uncheckable:
        return failopen.emit_pretool_passthrough()

    safe_roots_cache = [None]
    best = None

    for item in extracted.uncheckable:
        best = _pick_best(best, ("force_ask", "A-UNCHK", item.index, _UNCHK_NOTE))

    for unit in extracted.commands:
        hit = _evaluate_unit(unit, extracted, safe_roots_cache, environ)
        best = _pick_best(best, hit)

    if best is None:
        return failopen.emit_pretool_passthrough()

    return failopen.emit_pretool_decision(best[0], best[1], best[2], best[3])


def main(stdin_text, environ=None):
    """Evaluate a PreToolUse JSON event string.

    Returns None for 0-byte passthrough (non-hit, disabled, invalid input, or error),
    or a single-line JSON decision payload for deny/force_ask.
    Compatible with `os.environ` mappings and never mutates `environ`.
    """
    try:
        env = os.environ if environ is None else environ
        raw_dis = env.get("AGC_DISABLE_GUARD")
        if isinstance(raw_dis, str) and raw_dis.strip().lower() in _TRUTHY:
            return None

        if not isinstance(stdin_text, str) or not stdin_text.strip():
            return None

        raw_log = env.get("AGC_DEBUG_PAYLOAD_LOG")
        debug_log_on = isinstance(raw_log, str) and bool(raw_log.strip())
        raw_dbg = env.get("AGC_DEBUG_PAYLOAD")
        debug_flag_on = isinstance(raw_dbg, str) and raw_dbg.strip().lower() in _TRUTHY

        payload = _PARSE_FALLBACK
        if not debug_log_on and not debug_flag_on:
            payload = _fast_parse_json_object(stdin_text)

        if payload is _PARSE_FALLBACK:
            import json

            try:
                payload = json.loads(stdin_text)
            except ValueError:
                return None

        if not isinstance(payload, dict):
            return None

        if not debug_log_on and _try_fast_passthrough(payload):
            return None

        return _evaluate_payload(payload, env)
    except Exception:
        return None
