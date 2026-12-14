"""Disk, Git, SQL, and Docker guard rules: D-DISK, A-PUSHF, A-PUSHM, A-GITD, A-SQL, A-DOCK.

Hot-path safe: only imports re and agc.guard.lexer.
"""

from __future__ import annotations

import re

from agc.guard import lexer

_RULE_RANK = {
    "D-DISK": 95,
    "A-PUSHF": 35,
    "A-PUSHM": 30,
    "A-GITD": 25,
    "A-SQL": 20,
    "A-DOCK": 15,
}

_HIT_DISK = ("deny", "D-DISK", "destructive disk formatting or partitioning command")
_HIT_PUSHF = ("force_ask", "A-PUSHF", "destructive git push flag or refspec requires confirmation")
_HIT_PUSHM = ("force_ask", "A-PUSHM", "git push directly targeting main or master requires confirmation")
_HIT_GITD = ("force_ask", "A-GITD", "destructive git workspace reset or clean requires confirmation")
_HIT_SQL = ("force_ask", "A-SQL", "destructive SQL DROP or TRUNCATE statement requires confirmation")
_HIT_DOCK = ("force_ask", "A-DOCK", "destructive docker prune or volume removal requires confirmation")

_DISK_CMDS = frozenset({"format-volume", "clear-disk", "initialize-disk", "diskpart"})
_FORMAT_DRIVE_RE = re.compile(r"^[A-Za-z]:\\?$")

_GIT_GLOBAL_VAL_FLAGS = frozenset(
    {
        "-c",
        "-C",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
    }
)
_GIT_PUSH_VAL_FLAGS = frozenset(
    {
        "-o",
        "--push-option",
        "--repo",
        "--receive-pack",
        "--exec",
    }
)
_PROTECTED_REFS = frozenset({"main", "master", "refs/heads/main", "refs/heads/master"})
_WHOLE_TREE_PATHS = frozenset({".", "./", ".\\", ":/", ":/."})

_SQL_CLI_CMDS = frozenset(
    {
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
_DANGEROUS_SQL_RE = re.compile(
    r"\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE(?:\s+TABLE)?)\b",
    re.IGNORECASE,
)
_PURE_CLI_FLAG_RE = re.compile(r"^--?[A-Za-z0-9_-]+$")

_DOCKER_GLOBAL_VAL_FLAGS = frozenset(
    {
        "--host",
        "-c",
        "--context",
        "--config",
        "-l",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
    }
)
_DOCKER_COMPOSE_VAL_FLAGS = frozenset(
    {
        "-f",
        "--file",
        "-p",
        "--project-name",
        "--profile",
        "--env-file",
        "--project-directory",
        "--ansi",
        "--progress",
    }
)


def _pick_stricter(
    current: tuple[str, str, str] | None,
    candidate: tuple[str, str, str] | None,
) -> tuple[str, str, str] | None:
    if candidate is None:
        return current
    if current is None:
        return candidate
    if _RULE_RANK.get(candidate[1], 0) > _RULE_RANK.get(current[1], 0):
        return candidate
    return current


def _eval_disk(cmd: str, args: list[lexer.Token]) -> tuple[str, str, str] | None:
    if cmd in _DISK_CMDS:
        return _HIT_DISK
    if cmd == "format":
        for tok in args:
            if _FORMAT_DRIVE_RE.match(tok.value.strip()):
                return _HIT_DISK
    return None


def _skip_git_globals(args: list[lexer.Token]) -> tuple[str, list[lexer.Token]]:
    i = 0
    while i < len(args):
        tok = args[i]
        v = tok.value
        if v == "--":
            return "", []
        if v.startswith("-"):
            if "=" in v:
                i += 1
                continue
            if v in _GIT_GLOBAL_VAL_FLAGS:
                i += 2
                continue
            # Attached short value like -Cpath or -ckey=val
            if (v.startswith("-C") or v.startswith("-c")) and len(v) > 2:
                i += 1
                continue
            i += 1
            continue
        return v.lower(), args[i + 1 :]
    return "", []


def _eval_git_push(rest: list[lexer.Token]) -> tuple[str, str, str] | None:
    best: tuple[str, str, str] | None = None
    positionals: list[str] = []
    has_repo_flag = False
    positional_only = False

    i = 0
    while i < len(rest):
        tok = rest[i]
        v = tok.value
        vl = v.lower()
        if not positional_only and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and v.startswith("-") and len(v) > 1:
            if vl in ("--force", "--force-with-lease", "--force-if-includes", "--mirror", "--delete"):
                best = _pick_stricter(best, _HIT_PUSHF)
                i += 1
                continue
            if vl.startswith("--force-with-lease="):
                best = _pick_stricter(best, _HIT_PUSHF)
                i += 1
                continue
            if not v.startswith("--"):
                # Short flag bundle like -f, -d, -fu, -uf, -du
                flags = v[1:]
                if "f" in flags or "d" in flags:
                    best = _pick_stricter(best, _HIT_PUSHF)
                if flags == "o" and i + 1 < len(rest):
                    i += 2
                    continue
                i += 1
                continue
            if vl == "--repo" and i + 1 < len(rest):
                has_repo_flag = True
                i += 2
                continue
            if vl.startswith("--repo="):
                has_repo_flag = True
                i += 1
                continue
            if vl in _GIT_PUSH_VAL_FLAGS and i + 1 < len(rest):
                i += 2
                continue
            i += 1
            continue

        positionals.append(v)
        i += 1

    # Determine refspecs: with --repo all positionals are refspecs; otherwise positionals[1:]
    if has_repo_flag:
        refspecs = positionals
    elif len(positionals) >= 2:
        refspecs = positionals[1:]
    elif len(positionals) == 1 and positionals[0].startswith(("+", ":")):
        refspecs = positionals
    else:
        refspecs = []

    for ref in refspecs:
        if ref.startswith("+"):
            best = _pick_stricter(best, _HIT_PUSHF)
        if ref.startswith(":") and len(ref) > 1:
            best = _pick_stricter(best, _HIT_PUSHF)
            continue

        clean_ref = ref[1:] if ref.startswith("+") else ref
        if ":" in clean_ref:
            dst = clean_ref.split(":", 1)[1]
        else:
            dst = clean_ref

        if dst in _PROTECTED_REFS:
            best = _pick_stricter(best, _HIT_PUSHM)

    return best


def _eval_git_destructive(subcmd: str, rest: list[lexer.Token]) -> tuple[str, str, str] | None:
    if subcmd == "reset":
        for tok in rest:
            if tok.value == "--":
                break
            if tok.value.lower() == "--hard":
                return _HIT_GITD
        return None

    if subcmd == "clean":
        for tok in rest:
            v = tok.value
            if v == "--":
                break
            if v.lower() == "--force":
                return _HIT_GITD
            if v.startswith("-") and not v.startswith("--") and "f" in v[1:]:
                return _HIT_GITD
        return None

    if subcmd == "checkout":
        has_dashdash = False
        after_dashdash: list[str] = []
        before_dashdash: list[str] = []
        creates_branch = False

        i = 0
        while i < len(rest):
            tok = rest[i]
            v = tok.value
            if not has_dashdash and v == "--":
                has_dashdash = True
                i += 1
                continue
            if has_dashdash:
                after_dashdash.append(v)
                i += 1
                continue
            if v.startswith("-"):
                if v in ("-b", "-B", "--orphan"):
                    creates_branch = True
                    i += 2
                    continue
                i += 1
                continue
            before_dashdash.append(v)
            i += 1

        if has_dashdash:
            if any(p in _WHOLE_TREE_PATHS for p in after_dashdash):
                return _HIT_GITD
            return None
        if not creates_branch and any(p in _WHOLE_TREE_PATHS for p in before_dashdash):
            return _HIT_GITD
        return None

    if subcmd == "restore":
        staged_only = False
        explicit_worktree = False
        paths_arg: list[str] = []
        positional_only = False

        i = 0
        while i < len(rest):
            tok = rest[i]
            v = tok.value
            vl = v.lower()
            if not positional_only and v == "--":
                positional_only = True
                i += 1
                continue
            if not positional_only and v.startswith("-") and len(v) > 1:
                if vl == "--staged" or (not v.startswith("--") and "S" in v[1:]):
                    staged_only = True
                if vl == "--worktree" or (not v.startswith("--") and "W" in v[1:]):
                    explicit_worktree = True
                if v == "-s" or vl == "--source":
                    i += 2
                    continue
                i += 1
                continue
            paths_arg.append(v)
            i += 1

        if staged_only and not explicit_worktree:
            return None
        if any(p in _WHOLE_TREE_PATHS for p in paths_arg):
            return _HIT_GITD
        return None

    return None


def expand_ps_arg_tokens(tok: lexer.Token, shell: str) -> list[lexer.Token]:
    """Expand static PowerShell parenthesized/concat/array argument expressions."""
    if shell == "ps" and not tok.quoted:
        rs = tok.raw.strip()
        if rs.startswith(("(", "@(")):
            expanded = lexer.expand_ps_target_tokens(tok)
            if expanded:
                return expanded
    return [tok]


def _eval_git(args: list[lexer.Token], shell: str = "ps") -> tuple[str, str, str] | None:
    if shell == "ps":
        eff_args: list[lexer.Token] = []
        for tok in args:
            eff_args.extend(expand_ps_arg_tokens(tok, "ps"))
    else:
        eff_args = args
    subcmd, rest = _skip_git_globals(eff_args)
    if not subcmd:
        return None
    if subcmd == "push":
        return _eval_git_push(rest)
    if subcmd in ("reset", "clean", "checkout", "restore"):
        return _eval_git_destructive(subcmd, rest)
    return None


def sanitize_sql_for_match(sql: str) -> str:
    """Strip SQL /*...*/ (nested) and -- ... comments and mask single-quoted SQL literals.

    Replaces stripped comments with a space so adjacent keywords stay separated, unwraps MySQL
    executable conditional comments (/*!...*/), and masks balanced '...' string literals
    (handling '' escapes) to '' so keywords inside string data do not false-positive.
    If backslash-escaped quotes (\\') appear anywhere in the SQL text, single-quote masking is
    disabled (fail-safe) so MySQL / PostgreSQL E'...' backslash escapes cannot desync quote parity.
    Unclosed single quotes are also left unmasked (fail-safe).
    """
    if "/*" not in sql and "--" not in sql and "'" not in sql:
        return sql
    mask_sq = "\\'" not in sql
    out: list[str] = []
    n = len(sql)
    i = 0
    in_dq = False
    mysql_exec_depth = 0

    while i < n:
        ch = sql[i]
        if in_dq:
            out.append(ch)
            if ch == '"':
                if i + 1 < n and sql[i + 1] == '"':
                    out.append('"')
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "'" and mask_sq:
            j = i + 1
            closed = False
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                j += 1
            if closed:
                out.append("''")
                i = j
            else:
                out.append(ch)
                i += 1
            continue

        if ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
            continue

        # Block comment /* ... */ (with MySQL /*! ... */ unwrapping and nested /* */ support)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            if i + 2 < n and sql[i + 2] == "!":
                mysql_exec_depth += 1
                out.append(" ")
                i += 3
                while i < n and sql[i].isdigit():
                    i += 1
                continue
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue

        if mysql_exec_depth > 0 and ch == "*" and i + 1 < n and sql[i + 1] == "/":
            mysql_exec_depth -= 1
            out.append(" ")
            i += 2
            continue

        # Line comment -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            out.append(" ")
            if nl == -1:
                break
            i = nl + 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _strip_sql_comments(sql: str) -> str:
    return sanitize_sql_for_match(sql)


def has_dangerous_sql(text: str) -> bool:
    """Return True if SQL text contains unmasked DROP/TRUNCATE after comment stripping & literal masking."""
    if not text:
        return False
    return bool(_DANGEROUS_SQL_RE.search(sanitize_sql_for_match(text)))


def _has_dangerous_sql(text: str) -> bool:
    return has_dangerous_sql(text)


def _unwrap_quoted_string_expr(text: str) -> str | None:
    """Unwrap one outer layer of a PS/shell string literal, here-string, comma-array, or static concat.

    Supports PS single-quoted strings (including '' -> ' unescaping and Unicode curly quotes),
    double-quoted strings, PS here-strings (@'\\n...\\n'@ / @"\\n...\\n"@, preserving literal ''
    inside single-quoted here-strings), bare comma-separated string arrays, parenthesized literals,
    and static '+' concatenations.
    Returns None if text is not a string/array expression.
    """
    s = text.strip()
    if not s:
        return None
    if s.startswith("@"):
        hs = lexer._find_ps_herestring_end(s, 0)
        if hs is not None and hs[2] == len(s):
            return s[hs[0] : hs[1]]
    if s[0] in lexer.PS_QUOTE_CHARS:
        val, end_i, quoted, _ = lexer._read_ps_token(s, 0)
        if quoted and end_i == len(s):
            return val
    if s.startswith(("(", "@(")):
        expanded = lexer.expand_ps_target_tokens(lexer.Token(s, s, False, ""))
        if expanded and all(t.quoted for t in expanded):
            return "\n".join(t.value for t in expanded)
    if "," in s:
        pieces = lexer._split_ps_expr_items(s, split_semicolon=False)
        if len(pieces) >= 2:
            unwrapped_parts: list[str] = []
            any_unwrapped = False
            for piece in pieces:
                sub = _unwrap_quoted_string_expr(piece)
                if sub is not None:
                    unwrapped_parts.append(sub)
                    any_unwrapped = True
                else:
                    unwrapped_parts.append(piece)
            if any_unwrapped:
                return "\n".join(unwrapped_parts)
    if "+" in s and s[0] in lexer.PS_QUOTE_CHARS:
        collapsed = lexer._collapse_static_ps_concat(s)
        if collapsed != s:
            return collapsed
    return None


def _strip_print_flags(cname: str, payload_toks: list[lexer.Token], shell: str) -> list[lexer.Token]:
    """Skip leading print command formatting flags such as -n / -NoNewline / -InputObject."""
    i = 0
    while i < len(payload_toks):
        tok = payload_toks[i]
        if tok.quoted:
            break
        vl = tok.value.lower()
        if shell == "posix" and cname == "echo" and vl in ("-n", "-e", "-ne", "-en"):
            i += 1
            continue
        if shell == "ps" and cname in ("echo", "write-output", "write-host"):
            if vl in ("-nonewline", "-inputobject"):
                i += 1
                continue
        break
    return payload_toks[i:] if i < len(payload_toks) else payload_toks


def extract_piped_sql_payload(prev_raw: str, shell: str = "ps") -> str:
    """Shared piped-SQL extractor for both rules_vcs_sql and tripwire.

    Unwraps one outer shell quote layer from upstream string expressions ('...' with ''
    unescaping, "..." strings, PS here-strings @'...'@/@"..."@, bare comma arrays, static PS
    concat/parens) and print commands (echo / Write-Output / Write-Host / printf) BEFORE SQL
    literal masking runs.
    """
    if not prev_raw:
        return ""
    raw = prev_raw.strip()
    if not raw:
        return ""

    if shell == "cmd":
        unwrapped_whole = _unwrap_quoted_string_expr(raw)
        if unwrapped_whole is not None:
            return unwrapped_whole
        toks, _ = lexer.tokenize_cmd(raw)
        if toks:
            cname = lexer.normalize_cmd_name(toks[0].value)
            if cname in ("echo", "write-output", "write-host", "printf") and len(toks) >= 2:
                ptoks = _strip_print_flags(cname, toks[1:], "cmd")
                joined = " ".join(t.value for t in ptoks)
                if not any(t.quoted for t in ptoks):
                    unwrapped = _unwrap_quoted_string_expr(joined)
                    if unwrapped is not None:
                        return unwrapped
                return joined
            if len(toks) == 1 and toks[0].quoted:
                return toks[0].value
        return raw

    if shell == "posix":
        toks, _ = lexer.tokenize_posix(raw)
        if toks:
            cname = lexer.normalize_cmd_name(toks[0].value)
            if cname in ("echo", "printf") and len(toks) >= 2:
                ptoks = _strip_print_flags(cname, toks[1:], "posix")
                return " ".join(t.value for t in ptoks)
            if len(toks) == 1 and toks[0].quoted:
                return toks[0].value
        return raw

    # PowerShell (default)
    toks, _ = lexer.tokenize_ps(raw)
    if toks:
        cname = lexer.normalize_cmd_name(toks[0].value)
        if cname in ("echo", "write-output", "write-host", "printf") and len(toks) >= 2:
            ptoks = _strip_print_flags(cname, toks[1:], "ps")
            parts: list[str] = []
            for t in ptoks:
                if not t.quoted and (t.raw.strip().startswith(("(", "@(")) or "," in t.raw):
                    expanded = lexer.expand_ps_target_tokens(t)
                    parts.extend(sub.value for sub in expanded)
                else:
                    parts.append(t.value)
            return "\n".join(parts)
        if len(toks) == 1 and toks[0].quoted:
            return toks[0].value

    unwrapped_expr = _unwrap_quoted_string_expr(raw)
    if unwrapped_expr is not None:
        return unwrapped_expr
    return raw


def _extract_piped_sql_payload(prev_raw: str, shell: str) -> str:
    return extract_piped_sql_payload(prev_raw, shell)


def _has_dynamic_arg(args: list[lexer.Token], shell: str) -> bool:
    """Return True if any argument token remains dynamic/unresolved after static PS expansion."""
    for tok in args:
        sub_toks: list[lexer.Token]
        if shell == "ps" and not tok.quoted and tok.value.startswith("-") and ":" in tok.raw:
            val_tok = lexer.split_ps_colon_value(tok)
            sub_toks = expand_ps_arg_tokens(val_tok, "ps") if val_tok is not None else [tok]
        else:
            sub_toks = expand_ps_arg_tokens(tok, shell)
        for sub in sub_toks:
            v = sub.value.strip()
            if not v:
                continue
            if shell == "ps":
                if sub.quote_char == "'":
                    continue
                if "$(" in v:
                    return True
                if not sub.quoted and (
                    v.startswith(("(", "@(", "{"))
                    or (v.startswith("@") and len(v) > 1 and (v[1].isalpha() or v[1] == "_"))
                ):
                    return True
            elif shell == "posix":
                if sub.quote_char == "'":
                    continue
                if "$(" in v or "`" in v:
                    return True
            elif shell == "cmd":
                if not sub.quoted and ("(" in v or ")" in v):
                    return True
    return False


def _eval_sql(seg: lexer.CommandSegment) -> tuple[str, str, str] | None:
    # Check all argument values passed to a database execution CLI
    args = seg.tokens[1:]
    for tok in args:
        v = tok.value
        if not v:
            continue
        if v.startswith("-") and not tok.quoted:
            if _PURE_CLI_FLAG_RE.match(v):
                continue
            if "=" in v:
                _, _, rhs = v.partition("=")
                if rhs and _has_dangerous_sql(rhs):
                    return _HIT_SQL
            if ":" in v:
                if seg.shell == "ps":
                    val_tok = lexer.split_ps_colon_value(tok)
                    if val_tok is not None:
                        for sub in expand_ps_arg_tokens(val_tok, "ps"):
                            if sub.value and _has_dangerous_sql(sub.value):
                                return _HIT_SQL
                else:
                    _, _, rhs = v.partition(":")
                    if rhs and _has_dangerous_sql(rhs):
                        return _HIT_SQL
            # Compact short option with inline SQL payload: -e"DROP ...", -c"DROP ...", -Q"DROP ..."
            if not v.startswith("--") and len(v) > 2 and v[1] in ("c", "e", "Q", "q", "E"):
                if _has_dangerous_sql(v[2:]):
                    return _HIT_SQL
            # SQL payload starting with a line comment (-- comment\nDROP TABLE ...)
            if _has_dangerous_sql(v):
                return _HIT_SQL
            continue
        for sub in expand_ps_arg_tokens(tok, seg.shell):
            if sub.value and _has_dangerous_sql(sub.value):
                return _HIT_SQL

    # Also check piped stdin if previous segment emits SQL text directly into the DB CLI
    if seg.has_pipe_in and seg.prev_raw:
        piped_sql = extract_piped_sql_payload(seg.prev_raw, seg.shell)
        if _has_dangerous_sql(piped_sql):
            return _HIT_SQL
    return None


def _has_compose_volumes_flag(down_args: list[lexer.Token]) -> bool:
    for tok in down_args:
        v = tok.value
        vl = v.lower()
        if v == "--":
            break
        if vl == "--volumes":
            return True
        if v.startswith("-") and not v.startswith("--") and "v" in v[1:]:
            return True
    return False


def _eval_docker_compose(rest: list[lexer.Token]) -> tuple[str, str, str] | None:
    i = 0
    while i < len(rest):
        tok = rest[i]
        v = tok.value
        vl = v.lower()
        if v == "--":
            i += 1
            break
        if v.startswith("-"):
            if "=" in v:
                i += 1
                continue
            if vl in _DOCKER_COMPOSE_VAL_FLAGS:
                i += 2
                continue
            i += 1
            continue
        if vl == "down" and _has_compose_volumes_flag(rest[i + 1 :]):
            return _HIT_DOCK
        return None
    return None


def _eval_docker(args: list[lexer.Token]) -> tuple[str, str, str] | None:
    i = 0
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if v == "--":
            return None
        if v.startswith("-"):
            if "=" in v:
                i += 1
                continue
            if vl in _DOCKER_GLOBAL_VAL_FLAGS or v == "-H":
                i += 2
                continue
            i += 1
            continue
        sub = vl
        rest = args[i + 1 :]
        if sub == "system":
            for rt in rest:
                if rt.value == "--":
                    return None
                if not rt.value.startswith("-"):
                    return _HIT_DOCK if rt.value.lower() == "prune" else None
            return None
        if sub == "volume":
            for rt in rest:
                if rt.value == "--":
                    return None
                if not rt.value.startswith("-"):
                    return _HIT_DOCK if rt.value.lower() in ("prune", "rm", "remove") else None
            return None
        if sub == "compose":
            return _eval_docker_compose(rest)
        return None
    return None


def evaluate(plan: lexer.ExpandedPlan) -> tuple[str, str, str] | None:
    """Evaluate D-DISK, A-PUSHF, A-PUSHM, A-GITD, A-SQL, and A-DOCK across an ExpandedPlan."""
    best: tuple[str, str, str] | None = None

    for seg in plan.segments:
        if not seg.tokens:
            continue
        cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
        args = seg.tokens[1:]

        hit: tuple[str, str, str] | None = None
        if cmd in _DISK_CMDS or cmd == "format":
            hit = _eval_disk(cmd, args)
        elif cmd == "git":
            hit = _eval_git(args, seg.shell)
            if hit is None and not seg.has_splat and not _has_dynamic_arg(args, seg.shell):
                seg.verified_git_safe = True
        elif cmd in _SQL_CLI_CMDS:
            hit = _eval_sql(seg)
            if hit is None and not seg.has_splat and not _has_dynamic_arg(args, seg.shell):
                seg.verified_sql_safe = True
        elif cmd == "docker":
            hit = _eval_docker(args)
        elif cmd == "docker-compose":
            hit = _eval_docker_compose(args)

        best = _pick_stricter(best, hit)

    return best
