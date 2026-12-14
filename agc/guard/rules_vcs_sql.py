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
        "--signed",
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


def _eval_git(args: list[lexer.Token]) -> tuple[str, str, str] | None:
    subcmd, rest = _skip_git_globals(args)
    if not subcmd:
        return None
    if subcmd == "push":
        return _eval_git_push(rest)
    if subcmd in ("reset", "clean", "checkout", "restore"):
        return _eval_git_destructive(subcmd, rest)
    return None


def _strip_sql_comments(sql: str) -> str:
    """Strip SQL /*...*/ (including nested) and -- ... comments outside SQL string literals.

    Replaces stripped comments with a single space so adjacent keywords remain token-separated.
    Unwraps MySQL executable conditional comments (/*!...*/).
    """
    if "/*" not in sql and "--" not in sql:
        return sql
    out: list[str] = []
    n = len(sql)
    i = 0
    in_sq = False
    in_dq = False
    mysql_exec_depth = 0

    while i < n:
        ch = sql[i]
        if in_sq:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and sql[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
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

        if ch == "'":
            in_sq = True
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


def _has_dangerous_sql(text: str) -> bool:
    if not text:
        return False
    return bool(_DANGEROUS_SQL_RE.search(_strip_sql_comments(text)))


def _eval_sql(seg: lexer.CommandSegment) -> tuple[str, str, str] | None:
    # Check all argument values passed to a database execution CLI
    args = seg.tokens[1:]
    for tok in args:
        v = tok.value
        if not v:
            continue
        if v.startswith("-"):
            if _PURE_CLI_FLAG_RE.match(v):
                continue
            if "=" in v:
                _, _, rhs = v.partition("=")
                if rhs and _has_dangerous_sql(rhs):
                    return _HIT_SQL
            if ":" in v:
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
        if _has_dangerous_sql(v):
            return _HIT_SQL

    # Also check piped stdin if previous segment emits SQL text directly into the DB CLI
    if seg.has_pipe_in and seg.prev_raw and _has_dangerous_sql(seg.prev_raw):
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
            hit = _eval_git(args)
        elif cmd in _SQL_CLI_CMDS:
            hit = _eval_sql(seg)
        elif cmd == "docker":
            hit = _eval_docker(args)
        elif cmd == "docker-compose":
            hit = _eval_docker_compose(args)

        best = _pick_stricter(best, hit)

    return best
