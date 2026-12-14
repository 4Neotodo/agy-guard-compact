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
        "--attr-source",
    }
)
_GIT_GLOBAL_BOOL_FLAGS = frozenset(
    {
        "-p",
        "--paginate",
        "-P",
        "--no-pager",
        "--no-replace-objects",
        "--bare",
        "--no-optional-locks",
        "--literal-pathspecs",
        "--glob-pathspecs",
        "--noglob-pathspecs",
        "--icase-pathspecs",
        "--no-lazy-fetch",
        "--no-advice",
        "-h",
        "--help",
        "-v",
        "--version",
        "--html-path",
        "--man-path",
        "--info-path",
        "--exec-path",
    }
)
_GIT_GLOBAL_EQ_FLAGS = frozenset(
    {
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--exec-path",
        "--list-cmds",
        "--attr-source",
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
_GIT_PUSH_KNOWN_BOOL_SHORT = frozenset("uvqn46")
_GIT_PUSH_KNOWN_BOOL_LONG = frozenset(
    {
        "--set-upstream",
        "--verbose",
        "--quiet",
        "--dry-run",
        "--porcelain",
        "--all",
        "--branches",
        "--tags",
        "--follow-tags",
        "--prune",
        "--atomic",
        "--signed",
        "--no-signed",
        "--no-verify",
        "--verify",
        "--thin",
        "--no-thin",
        "--progress",
        "--no-progress",
        "--ipv4",
        "--ipv6",
        "--no-recurse-submodules",
        "--no-force-with-lease",
        "--no-force-if-includes",
        "--no-atomic",
        "--no-thin",
        "--no-tags",
        "--no-follow-tags",
        "--no-prune",
    }
)
_GIT_PUSH_KNOWN_EQ_LONG = frozenset(
    {
        "--push-option",
        "--repo",
        "--receive-pack",
        "--exec",
        "--signed",
        "--recurse-submodules",
        "--force-with-lease",
    }
)
_GIT_KNOWN_SUBCMDS = frozenset(
    {
        "status",
        "log",
        "diff",
        "show",
        "branch",
        "checkout",
        "switch",
        "add",
        "commit",
        "pull",
        "fetch",
        "push",
        "reset",
        "clean",
        "restore",
        "merge",
        "rebase",
        "stash",
        "tag",
        "remote",
        "rev-parse",
        "rev-list",
        "describe",
        "shortlog",
        "ls-files",
        "grep",
        "blame",
        "cherry-pick",
        "revert",
        "clone",
        "init",
        "config",
        "version",
        "help",
        "mv",
        "rm",
        "worktree",
        "submodule",
        "bisect",
        "reflog",
        "archive",
        "notes",
        "format-patch",
        "am",
        "apply",
        "ls-remote",
        "ls-tree",
        "cat-file",
        "count-objects",
        "fsck",
        "gc",
        "prune",
        "pack-refs",
        "symbolic-ref",
        "update-ref",
        "for-each-ref",
        "name-rev",
        "merge-base",
        "check-ignore",
        "check-attr",
        "var",
        "whatchanged",
    }
)
_GIT_SUBCMD_FLAGS: dict[str, tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]] = {
    # subcmd: (short_bool_chars, short_val_chars, long_bool, long_val_or_eq)
    "status": (
        frozenset("sbvz"),
        frozenset("u"),
        frozenset(
            {
                "--short",
                "--branch",
                "--show-stash",
                "--porcelain",
                "--long",
                "--verbose",
                "--ignored",
                "--no-renames",
                "--renames",
                "--ahead-behind",
                "--no-ahead-behind",
                "--no-column",
            }
        ),
        frozenset({"--untracked-files", "--ignored", "--ignore-submodules", "--porcelain", "--column"}),
    ),
    "log": (
        frozenset("pGSV"),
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
                "--branches",
                "--tags",
                "--remotes",
                "--merges",
                "--no-merges",
                "--first-parent",
                "--reverse",
                "--patch",
                "--no-patch",
                "--follow",
                "--abbrev-commit",
                "--no-abbrev-commit",
            }
        ),
        frozenset(
            {
                "--max-count",
                "--skip",
                "--since",
                "--after",
                "--until",
                "--before",
                "--author",
                "--committer",
                "--grep",
                "--format",
                "--pretty",
                "--date",
                "--decorate",
            }
        ),
    ),
    "diff": (
        frozenset("pwbsq"),
        frozenset("U"),
        frozenset(
            {
                "--cached",
                "--staged",
                "--stat",
                "--numstat",
                "--shortstat",
                "--summary",
                "--name-only",
                "--name-status",
                "--no-index",
                "--no-patch",
                "--patch",
                "--raw",
                "--check",
                "--color",
                "--no-color",
                "--ignore-all-space",
                "--ignore-space-change",
                "--ignore-space-at-eol",
                "--minimal",
                "--patience",
                "--histogram",
            }
        ),
        frozenset({"--unified", "--color", "--diff-filter", "--output", "--src-prefix", "--dst-prefix", "--word-diff"}),
    ),
    "show": (
        frozenset("sqp"),
        frozenset("U"),
        frozenset({"--stat", "--name-only", "--name-status", "--oneline", "--no-patch", "--patch", "--color", "--no-color"}),
        frozenset({"--format", "--pretty", "--date", "--unified", "--color"}),
    ),
    "branch": (
        frozenset("arlvfDdMmCcqu"),
        frozenset(),
        frozenset(
            {
                "--all",
                "--remotes",
                "--list",
                "--verbose",
                "--show-current",
                "--merged",
                "--no-merged",
                "--contains",
                "--no-contains",
                "--delete",
                "--move",
                "--copy",
                "--quiet",
                "--force",
                "--track",
                "--no-track",
                "--unset-upstream",
                "--color",
                "--no-color",
            }
        ),
        frozenset({"--sort", "--format", "--points-at", "--set-upstream-to", "--color", "--contains", "--merged"}),
    ),
    "switch": (
        frozenset("dfqm"),
        frozenset("cC"),
        frozenset({"--detach", "--force", "--quiet", "--merge", "--track", "--no-track", "--guess", "--no-guess"}),
        frozenset({"--create", "--force-create", "--orphan", "--conflict"}),
    ),
    "add": (
        frozenset("nvfiuApNe"),
        frozenset(),
        frozenset(
            {
                "--dry-run",
                "--verbose",
                "--force",
                "--interactive",
                "--patch",
                "--edit",
                "--update",
                "--all",
                "--no-all",
                "--intent-to-add",
                "--refresh",
                "--ignore-errors",
                "--ignore-missing",
                "--renormalize",
            }
        ),
        frozenset({"--chmod", "--pathspec-from-file"}),
    ),
    "commit": (
        frozenset("apsvqneSoiz"),
        frozenset("mFcCtu"),
        frozenset(
            {
                "--all",
                "--patch",
                "--signoff",
                "--no-signoff",
                "--gpg-sign",
                "--no-gpg-sign",
                "--verbose",
                "--quiet",
                "--no-verify",
                "--verify",
                "--amend",
                "--no-edit",
                "--edit",
                "--allow-empty",
                "--allow-empty-message",
                "--dry-run",
                "--short",
                "--branch",
                "--porcelain",
                "--long",
                "--null",
                "--reset-author",
                "--status",
                "--no-status",
                "--only",
                "--include",
            }
        ),
        frozenset(
            {
                "--message",
                "--file",
                "--reedit-message",
                "--reuse-message",
                "--fixup",
                "--squash",
                "--author",
                "--date",
                "--cleanup",
                "--template",
                "--trailer",
                "--untracked-files",
                "--gpg-sign",
                "--pathspec-from-file",
            }
        ),
    ),
    "pull": (
        frozenset("qvrf"),
        frozenset("sX"),
        frozenset(
            {
                "--quiet",
                "--verbose",
                "--rebase",
                "--no-rebase",
                "--ff",
                "--no-ff",
                "--ff-only",
                "--squash",
                "--no-squash",
                "--commit",
                "--no-commit",
                "--edit",
                "--no-edit",
                "--autostash",
                "--no-autostash",
                "--prune",
                "--tags",
                "--no-tags",
                "--all",
                "--force",
                "--recurse-submodules",
                "--no-recurse-submodules",
            }
        ),
        frozenset({"--rebase", "--strategy", "--strategy-option", "--depth", "--recurse-submodules"}),
    ),
    "fetch": (
        frozenset("afpqtvu"),
        frozenset("j"),
        frozenset({"--all", "--append", "--dry-run", "--force", "--multiple", "--prune", "--prune-tags", "--quiet", "--tags", "--no-tags", "--verbose", "--unshallow"}),
        frozenset({"--depth", "--jobs", "--recurse-submodules", "--refmap"}),
    ),
    "reset": (
        frozenset("qpN"),
        frozenset(),
        frozenset({"--soft", "--mixed", "--merge", "--keep", "--quiet", "--patch", "--no-refresh", "--refresh", "--intent-to-add", "--recurse-submodules", "--no-recurse-submodules", "--pathspec-file-nul"}),
        frozenset({"--pathspec-from-file"}),
    ),
    "clean": (
        frozenset("ndxXqi"),
        frozenset("e"),
        frozenset({"--dry-run", "--quiet", "--interactive"}),
        frozenset({"--exclude"}),
    ),
    "checkout": (
        frozenset("qtlmp"),
        frozenset("bB"),
        frozenset({"--quiet", "--track", "--no-track", "--detach", "--merge", "--patch", "--ours", "--theirs", "--guess", "--no-guess", "--recurse-submodules", "--no-recurse-submodules", "--progress", "--no-progress"}),
        frozenset({"--orphan", "--conflict", "--pathspec-from-file"}),
    ),
    "restore": (
        frozenset("SWqpm"),
        frozenset("s"),
        frozenset({"--staged", "--worktree", "--quiet", "--patch", "--merge", "--ours", "--theirs", "--overlay", "--no-overlay", "--recurse-submodules", "--no-recurse-submodules", "--progress", "--no-progress", "--ignore-unmerged", "--ignore-skip-worktree-bits"}),
        frozenset({"--source", "--conflict", "--pathspec-from-file"}),
    ),
}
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
        "osql",
        "duckdb",
        "mongosh",
        "clickhouse",
        "clickhouse-client",
        "invoke-sqlcmd",
    }
)
_SQL_KNOWN_FLAGS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    # client: (known_bool_flags_lower, known_val_flags_lower)
    # NOTE: External SQL file-execution flags (-f/--file/-i/-init/--queries-file/-InputFile)
    # are intentionally EXCLUDED so commands executing uninspected external files NEVER receive
    # verified_sql_safe=True (R5-ADV-G1).
    "psql": (
        frozenset({"-q", "--quiet", "-t", "--tuples-only", "-a", "-x", "--expanded", "-e", "--echo-queries", "--no-align", "--csv", "-?", "--help", "--version", "--truncate"}),
        frozenset({"-c", "--command", "-d", "--dbname", "-u", "--username", "-h", "--host", "-p", "--port", "-o", "--output", "-v", "--set", "--variable"}),
    ),
    "mysql": (
        frozenset({"-b", "--batch", "-n", "--skip-column-names", "-s", "--silent", "-t", "--table", "-v", "--verbose", "--version", "--help", "-f", "--force"}),
        frozenset({"-e", "--execute", "-u", "--user", "-p", "--password", "-h", "--host", "-d", "--database", "--port", "--protocol", "--socket", "--default-character-set"}),
    ),
    "mariadb": (
        frozenset({"-b", "--batch", "-n", "--skip-column-names", "-s", "--silent", "-t", "--table", "-v", "--verbose", "--version", "--help", "-f", "--force"}),
        frozenset({"-e", "--execute", "-u", "--user", "-p", "--password", "-h", "--host", "-d", "--database", "--port", "--protocol", "--socket", "--default-character-set"}),
    ),
    "sqlite3": (
        frozenset({"-header", "-noheader", "-column", "-csv", "-json", "-line", "-list", "-markdown", "-table", "-readonly", "-bail", "-batch", "-echo", "-version", "-help"}),
        frozenset({"-cmd", "-separator", "-newline", "-nullvalue", "-vfs"}),
    ),
    "sqlite": (
        frozenset({"-header", "-noheader", "-column", "-csv", "-json", "-line", "-list", "-markdown", "-table", "-readonly", "-bail", "-batch", "-echo", "-version", "-help"}),
        frozenset({"-cmd", "-separator", "-newline", "-nullvalue", "-vfs"}),
    ),
    "sqlcmd": (
        frozenset({"-e", "-c", "-n", "-w", "-b", "-x", "-?", "-r"}),
        frozenset({"-s", "-u", "-p", "-d", "-q", "-o", "-h", "-v", "-l", "-t"}),
    ),
    "osql": (
        frozenset({"-e", "-n", "-b", "-p", "-?"}),
        frozenset({"-s", "-u", "-p", "-d", "-q", "-o", "-h", "-w", "-l", "-t"}),
    ),
    "duckdb": (
        frozenset({"-readonly", "-csv", "-json", "-markdown", "-box", "-table", "-list", "-line", "-header", "-noheader", "-bail", "-batch", "-version", "-help"}),
        frozenset({"-c", "-cmd", "-separator", "-nullvalue"}),
    ),
    "mongosh": (
        frozenset({"--quiet", "--nodb", "--norc", "--json", "--version", "--help"}),
        frozenset({"--eval", "--host", "--port", "--username", "--password", "--authenticationdatabase"}),
    ),
    "clickhouse": (
        frozenset({"-m", "--multiline", "--progress", "--time", "--version", "--help"}),
        frozenset({"-q", "--query", "-h", "--host", "--port", "-u", "--user", "--password", "-d", "--database", "--format"}),
    ),
    "clickhouse-client": (
        frozenset({"-m", "--multiline", "--progress", "--time", "--version", "--help"}),
        frozenset({"-q", "--query", "-h", "--host", "--port", "-u", "--user", "--password", "-d", "--database", "--format"}),
    ),
    "invoke-sqlcmd": (
        frozenset({"-trustservercertificate", "-encrypt", "-abortonerror", "-includeSqlUserErrors".lower(), "-suppressprovidercontextwarning", "-verbose", "-debug"}),
        frozenset({"-query", "-serverinstance", "-database", "-username", "-password", "-connectionstring", "-querytimeout", "-connectiontimeout", "-variable", "-outputas", "-erroraction", "-ea"}),
    ),
}
_SQL_EXTERNAL_EXEC_RE = re.compile(
    r"(?:^|[\s;])(?:\.(?:read|import|open|shell|system|once)\b|\\(?:i|ir|include|include_relative|!)\b|\\\.\s|source(?:\s+\S|$)|:r(?:\s+\S|$)|\bload\s*\()",
    re.IGNORECASE,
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


def _skip_git_globals(
    args: list[lexer.Token], shell: str = "ps"
) -> tuple[str, list[lexer.Token], bool]:
    """Skip leading git global options to locate the subcommand.

    Dynamic tokens ($opts, ${opts}, (...), %OPTS%, etc.) and unknown leading options are NEVER
    treated as the git subcommand and NEVER allowed to issue verified_git_safe=True; scanning
    continues forward so subsequent push/reset/clean/checkout/restore subcommands are still caught.
    Returns (subcmd, rest_tokens, all_globals_known).
    """
    i = 0
    all_globals_known = True
    while i < len(args):
        tok = args[i]
        v = tok.value
        if lexer.is_dynamic_token(tok, shell):
            all_globals_known = False
            i += 1
            continue
        if v == "--":
            return "", [], False
        if v.startswith("-"):
            if "=" in v:
                flag_head = v.split("=", 1)[0]
                if flag_head not in _GIT_GLOBAL_EQ_FLAGS:
                    all_globals_known = False
                i += 1
                continue
            if v in _GIT_GLOBAL_VAL_FLAGS:
                if i + 1 >= len(args):
                    all_globals_known = False
                    return "", [], False
                if lexer.is_dynamic_token(args[i + 1], shell):
                    all_globals_known = False
                i += 2
                continue
            # Attached short value like -Cpath or -ckey=val
            if (v.startswith("-C") or v.startswith("-c")) and len(v) > 2:
                i += 1
                continue
            if v in _GIT_GLOBAL_BOOL_FLAGS:
                i += 1
                continue
            # Unknown global option -> never sign verified_git_safe, continue scanning
            all_globals_known = False
            i += 1
            continue
        return v.lower(), args[i + 1 :], all_globals_known
    return "", [], False


def _git_subcmd_flags_all_known(subcmd: str, rest: list[lexer.Token]) -> bool:
    """Return True iff every option token in rest before '--' belongs to subcmd's closed whitelist."""
    if subcmd == "push":
        i = 0
        while i < len(rest):
            v = rest[i].value
            vl = v.lower()
            if v == "--":
                return True
            if v.startswith("-") and len(v) > 1:
                if v.startswith("--"):
                    if "=" in vl:
                        head = vl.split("=", 1)[0]
                        if head not in _GIT_PUSH_KNOWN_EQ_LONG:
                            return False
                        i += 1
                        continue
                    if vl in _GIT_PUSH_VAL_FLAGS:
                        if i + 1 >= len(rest):
                            return False
                        i += 2
                        continue
                    if vl in _GIT_PUSH_KNOWN_BOOL_LONG:
                        i += 1
                        continue
                    return False
                flags = v[1:]
                if flags == "o":
                    if i + 1 >= len(rest):
                        return False
                    i += 2
                    continue
                if all(ch in _GIT_PUSH_KNOWN_BOOL_SHORT for ch in flags):
                    i += 1
                    continue
                return False
            i += 1
        return True

    spec = _GIT_SUBCMD_FLAGS.get(subcmd)
    if spec is None:
        # Other known non-destructive subcmd: allow only if no option flags are present
        for tok in rest:
            if tok.value == "--":
                return True
            if tok.value.startswith("-") and len(tok.value) > 1:
                return False
        return True

    short_bool, short_val, long_bool, long_val_or_eq = spec
    i = 0
    while i < len(rest):
        v = rest[i].value
        vl = v.lower()
        if v == "--":
            return True
        if v.startswith("-") and len(v) > 1:
            if v.startswith("--"):
                if "=" in vl:
                    head = vl.split("=", 1)[0]
                    if head not in long_val_or_eq:
                        return False
                    i += 1
                    continue
                if vl in long_val_or_eq and vl not in long_bool:
                    if i + 1 >= len(rest):
                        return False
                    i += 2
                    continue
                if vl in long_bool:
                    i += 1
                    continue
                return False
            cluster = v[1:]
            j = 0
            consumed_next = False
            while j < len(cluster):
                ch = cluster[j]
                if ch in short_val:
                    if j + 1 < len(cluster):
                        # Attached value (e.g. -n10, -m"msg")
                        break
                    if i + 1 >= len(rest):
                        return False
                    consumed_next = True
                    break
                if ch in short_bool:
                    j += 1
                    continue
                return False
            i += 2 if consumed_next else 1
            continue
        i += 1
    return True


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


def _eval_git(args: list[lexer.Token], shell: str = "ps") -> tuple[tuple[str, str, str] | None, bool]:
    """Evaluate git rules and return (hit, verified_safe_candidate)."""
    if shell == "ps":
        eff_args: list[lexer.Token] = []
        for tok in args:
            eff_args.extend(expand_ps_arg_tokens(tok, "ps"))
    else:
        eff_args = args
    subcmd, rest, all_globals_known = _skip_git_globals(eff_args, shell)
    if not subcmd:
        return None, False
    hit: tuple[str, str, str] | None = None
    if subcmd == "push":
        hit = _eval_git_push(rest)
    elif subcmd in ("reset", "clean", "checkout", "restore"):
        hit = _eval_git_destructive(subcmd, rest)
    # When a dynamic token or unknown global option preceded subcmd (e.g. `$opts='-C'; git $opts repo push origin main`),
    # the first non-flag token may be the dynamic flag's argument rather than the real subcommand: scan forward!
    if not all_globals_known:
        best = hit
        for idx, tok in enumerate(rest):
            if tok.value == "--":
                break
            if lexer.is_dynamic_token(tok, shell):
                continue
            cand_sub = tok.value.lower()
            if cand_sub == "push":
                best = _pick_stricter(best, _eval_git_push(rest[idx + 1 :]))
            elif cand_sub in ("reset", "clean", "checkout", "restore"):
                best = _pick_stricter(best, _eval_git_destructive(cand_sub, rest[idx + 1 :]))
        return best, False
    if hit is not None:
        return hit, False
    safe_ok = (
        all_globals_known
        and subcmd in _GIT_KNOWN_SUBCMDS
        and _git_subcmd_flags_all_known(subcmd, rest)
    )
    return None, safe_ok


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
    eff_raw = lexer._strip_ps_return_prefix(raw)
    toks, _ = lexer.tokenize_ps(eff_raw)
    while toks and not toks[0].quoted and toks[0].value in ("&", "."):
        toks = toks[1:]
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

    unwrapped_expr = _unwrap_quoted_string_expr(eff_raw)
    if unwrapped_expr is not None:
        return unwrapped_expr
    return eff_raw


def _extract_piped_sql_payload(prev_raw: str, shell: str) -> str:
    return extract_piped_sql_payload(prev_raw, shell)


def _unwrap_sql_subexpr(raw_expr: str, shell: str = "ps", depth: int = 0) -> str:
    """Unwrap shell command-substitution/subexpression wrappers around a SQL payload.

    Strips balanced outer (...)/$(...)/@(...)/`...`, removes Write-Output/echo/Write-Host/printf
    prefixes, and unwraps one layer of outer shell quoting BEFORE SQL literal masking runs.
    """
    s = raw_expr.strip()
    if not s or depth > 4:
        return s

    cur_depth = depth
    while cur_depth <= 4 and s:
        if shell == "ps":
            if (
                s.startswith(("$(" , "@("))
                and s.endswith(")")
                and lexer._find_matching_delim(s, 1, "(", ")", "ps") == len(s) - 1
            ):
                s = s[2:-1].strip()
                cur_depth += 1
                continue
            if (
                s.startswith("(")
                and s.endswith(")")
                and lexer._find_matching_delim(s, 0, "(", ")", "ps") == len(s) - 1
            ):
                s = s[1:-1].strip()
                cur_depth += 1
                continue
        elif shell == "posix":
            if (
                s.startswith("$(")
                and s.endswith(")")
                and lexer._find_matching_delim(s, 1, "(", ")", "posix") == len(s) - 1
            ):
                s = s[2:-1].strip()
                cur_depth += 1
                continue
            if len(s) >= 2 and s[0] == "`" and s[-1] == "`" and s.find("`", 1) == len(s) - 1:
                s = s[1:-1].strip()
                cur_depth += 1
                continue
        break

    if not s:
        return ""

    if shell == "ps":
        segs = lexer._split_ps_raw_segments(s)
        if len(segs) > 1:
            return "\n".join(extract_piped_sql_payload(seg_s, "ps") for seg_s, _ in segs)
        return extract_piped_sql_payload(s, "ps")
    if shell == "posix":
        segs = lexer._split_posix_raw_segments(s)
        if len(segs) > 1:
            return "\n".join(extract_piped_sql_payload(seg_s, "posix") for seg_s, _ in segs)
        return extract_piped_sql_payload(s, "posix")
    return extract_piped_sql_payload(s, shell)


def _expand_embedded_subexprs_in_sql_str(text: str, shell: str) -> str:
    """Replace embedded $(...) (and POSIX `...`) command substitutions with unwrapped SQL text."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        if shell == "ps" and text[i] == "`" and i + 1 < n:
            out.append(text[i])
            out.append(text[i + 1])
            i += 2
            continue
        if shell == "posix" and text[i] == "\\" and i + 1 < n:
            out.append(text[i])
            out.append(text[i + 1])
            i += 2
            continue
        if text[i] == "$" and i + 1 < n and text[i + 1] == "(":
            end = lexer._find_matching_delim(text, i + 1, "(", ")", shell)
            if end != -1:
                inner = text[i + 2 : end]
                out.append(_unwrap_sql_subexpr(inner, shell, 1))
                i = end + 1
                continue
        if shell == "posix" and text[i] == "`":
            end = text.find("`", i + 1)
            if end != -1:
                inner = text[i + 1 : end]
                out.append(_unwrap_sql_subexpr(inner, "posix", 1))
                i = end + 1
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def extract_sql_arg_payloads(tok: lexer.Token, shell: str = "ps") -> list[str]:
    """Shared SQL argument extractor for both rules_vcs_sql and tripwire.

    Extracts pure SQL text from quoted args, static PS concats/arrays, and shell subexpressions
    like `(Write-Output 'DROP TABLE t;')` or `$(echo 'DROP TABLE t;')` so outer shell quotes and
    print prefixes are stripped BEFORE SQL comment stripping and literal masking run.
    """
    if tok.quoted:
        v = tok.value
        if shell == "ps" and tok.quote_char == '"' and "$(" in v:
            return [_expand_embedded_subexprs_in_sql_str(v, "ps")]
        if shell == "posix" and tok.quote_char == '"' and ("$(" in v or "`" in v):
            return [_expand_embedded_subexprs_in_sql_str(v, "posix")]
        return [v]

    raw = (tok.raw or tok.value).strip()
    if not raw:
        return []

    if shell == "ps":
        if (
            raw.startswith("$(")
            and raw.endswith(")")
            and lexer._find_matching_delim(raw, 1, "(", ")", "ps") == len(raw) - 1
        ):
            return [_unwrap_sql_subexpr(raw, "ps")]
        if (
            raw.startswith(("@(", "("))
            and raw.endswith(")")
            and lexer._find_matching_delim(raw, 1 if raw.startswith("@(") else 0, "(", ")", "ps")
            == len(raw) - 1
        ):
            payloads: list[str] = []
            for sub in lexer.expand_ps_target_tokens(tok):
                if sub.quoted:
                    payloads.extend(extract_sql_arg_payloads(sub, "ps"))
                else:
                    sub_raw = (sub.raw or sub.value).strip()
                    if sub_raw:
                        payloads.append(_unwrap_sql_subexpr(sub_raw, "ps"))
            return payloads
        if "$(" in raw:
            return [_expand_embedded_subexprs_in_sql_str(raw, "ps")]
        return [tok.value]

    if shell == "posix":
        if (
            raw.startswith("$(")
            and raw.endswith(")")
            and lexer._find_matching_delim(raw, 1, "(", ")", "posix") == len(raw) - 1
        ) or (len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`" and raw.find("`", 1) == len(raw) - 1):
            return [_unwrap_sql_subexpr(raw, "posix")]
        if "$(" in raw or "`" in raw:
            return [_expand_embedded_subexprs_in_sql_str(raw, "posix")]
        return [tok.value]

    return [tok.value]


def eval_sql_arg_tokens(args: list[lexer.Token], shell: str = "ps") -> bool:
    """Shared SQL argument-token scanner for both rules_vcs_sql and tripwire."""
    for tok in args:
        v = tok.value
        if not v:
            continue
        if v.startswith("-"):
            if _PURE_CLI_FLAG_RE.match(v):
                continue
            if "=" in v:
                _, _, rhs = v.partition("=")
                raw_rhs = tok.raw.partition("=")[2] if "=" in tok.raw else rhs
                if rhs:
                    rhs_tok = lexer.Token(
                        rhs,
                        raw_rhs,
                        tok.quoted,
                        tok.quote_char if tok.quoted else "",
                    )
                    for sql_text in extract_sql_arg_payloads(rhs_tok, shell):
                        if sql_text and has_dangerous_sql(sql_text):
                            return True
            if ":" in v:
                if shell == "ps":
                    val_tok = lexer.split_ps_colon_value(tok)
                    if val_tok is not None:
                        for sql_text in extract_sql_arg_payloads(val_tok, "ps"):
                            if sql_text and has_dangerous_sql(sql_text):
                                return True
                else:
                    _, _, rhs = v.partition(":")
                    if rhs and has_dangerous_sql(rhs):
                        return True
            # Compact short option with inline SQL payload: -e"DROP ...", -c"DROP ...", -Q"DROP ..."
            if not v.startswith("--") and len(v) > 2 and v[1] in ("c", "e", "Q", "q", "E"):
                raw_tail = tok.raw[2:] if (not tok.quoted and len(tok.raw) > 2) else v[2:]
                tail_tok = lexer.Token(
                    v[2:],
                    raw_tail,
                    tok.quoted,
                    tok.quote_char if tok.quoted else "",
                )
                for sql_text in extract_sql_arg_payloads(tail_tok, shell):
                    if sql_text and has_dangerous_sql(sql_text):
                        return True
            # SQL payload starting with a line comment (-- comment\nDROP TABLE ...)
            if has_dangerous_sql(v):
                return True
            continue
        for sql_text in extract_sql_arg_payloads(tok, shell):
            if sql_text and has_dangerous_sql(sql_text):
                return True
    return False


def _sql_flags_all_known(cmd: str, args: list[lexer.Token]) -> bool:
    """Return True iff every CLI flag token before '--' is in cmd's closed known-option table.

    Matches uniformly on dequoted `tok.value` so quoted flags (e.g. `'-f'`, `"--file=init.sql"`)
    behave identically to unquoted flags.
    """
    spec = _SQL_KNOWN_FLAGS.get(cmd)
    if spec is None:
        return False
    bool_flags, val_flags = spec
    i = 0
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if v == "--":
            return True
        if v.startswith("-") and len(v) > 1:
            if "=" in vl:
                head = vl.split("=", 1)[0]
                if head not in val_flags:
                    return False
                i += 1
                continue
            if ":" in vl:
                head = vl.split(":", 1)[0]
                if head not in val_flags and head not in bool_flags:
                    return False
                i += 1
                continue
            if vl in val_flags and vl not in bool_flags:
                if i + 1 >= len(args):
                    return False
                i += 2
                continue
            if vl in bool_flags or vl in val_flags:
                i += 1
                continue
            # Attached short value option like -c"SELECT 1" or -e"SHOW TABLES;"
            if not v.startswith("--") and len(v) > 2 and ("-" + v[1].lower()) in val_flags:
                i += 1
                continue
            return False
        i += 1
    return True


def _has_dynamic_arg(args: list[lexer.Token], shell: str) -> bool:
    """Return True if any argument token remains dynamic/unresolved ($var, (...), $(...), %var%, etc.)."""
    for tok in args:
        if shell == "ps" and not tok.quoted and tok.value.startswith("-") and ":" in tok.raw:
            val_tok = lexer.split_ps_colon_value(tok)
            sub_toks = expand_ps_arg_tokens(val_tok, "ps") if val_tok is not None else [tok]
        else:
            sub_toks = expand_ps_arg_tokens(tok, shell)
        for sub in sub_toks:
            if lexer.is_dynamic_token(sub, shell):
                return True
    return False


def _has_external_sql_directive(args: list[lexer.Token], shell: str) -> bool:
    """Return True if any SQL arg contains a meta-command executing an external file/shell (.read, \\i, \\include, source, :r, load())."""
    for tok in args:
        v = tok.value
        if v and _SQL_EXTERNAL_EXEC_RE.search(v):
            return True
        for payload in extract_sql_arg_payloads(tok, shell):
            if payload and _SQL_EXTERNAL_EXEC_RE.search(payload):
                return True
        if v.startswith("-"):
            candidates: list[str] = []
            if "=" in v:
                _, _, rhs = v.partition("=")
                if rhs:
                    candidates.append(rhs)
                    stripped = rhs.strip("\"'")
                    if stripped and stripped != rhs:
                        candidates.append(stripped)
            if ":" in v:
                if shell == "ps":
                    val_tok = lexer.split_ps_colon_value(tok)
                    if val_tok is not None and val_tok.value:
                        candidates.append(val_tok.value)
                else:
                    _, _, rhs = v.partition(":")
                    if rhs:
                        candidates.append(rhs)
                        stripped = rhs.strip("\"'")
                        if stripped and stripped != rhs:
                            candidates.append(stripped)
            if not v.startswith("--") and len(v) > 2 and v[1] in ("c", "e", "Q", "q", "E"):
                tail = v[2:]
                if tail:
                    candidates.append(tail)
                    stripped = tail.strip("\"'")
                    if stripped and stripped != tail:
                        candidates.append(stripped)
            for cand in candidates:
                if _SQL_EXTERNAL_EXEC_RE.search(cand):
                    return True
    return False


def _eval_sql(seg: lexer.CommandSegment) -> tuple[str, str, str] | None:
    # Check all argument values passed to a database execution CLI via shared extractor
    if eval_sql_arg_tokens(seg.tokens[1:], seg.shell):
        return _HIT_SQL

    # Also check piped stdin if any upstream segment in the pipeline emits SQL text into the DB CLI
    if seg.has_pipe_in:
        upstreams = seg.pipe_prev_raws if seg.pipe_prev_raws else ([seg.prev_raw] if seg.prev_raw else [])
        for up_raw in upstreams:
            piped_sql = extract_piped_sql_payload(up_raw, seg.shell)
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


def _eval_docker_compose(rest: list[lexer.Token], shell: str = "ps") -> tuple[str, str, str] | None:
    i = 0
    saw_dynamic = False
    while i < len(rest):
        tok = rest[i]
        v = tok.value
        vl = v.lower()
        if lexer.is_dynamic_token(tok, shell):
            saw_dynamic = True
            i += 1
            continue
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
        if saw_dynamic:
            i += 1
            continue
        return None
    return None


def _eval_docker(args: list[lexer.Token], shell: str = "ps") -> tuple[str, str, str] | None:
    i = 0
    saw_dynamic = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if lexer.is_dynamic_token(tok, shell):
            saw_dynamic = True
            i += 1
            continue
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
                if not rt.value.startswith("-") and not lexer.is_dynamic_token(rt, shell):
                    return _HIT_DOCK if rt.value.lower() == "prune" else None
            return None
        if sub == "volume":
            for rt in rest:
                if rt.value == "--":
                    return None
                if not rt.value.startswith("-") and not lexer.is_dynamic_token(rt, shell):
                    return _HIT_DOCK if rt.value.lower() in ("prune", "rm", "remove") else None
            return None
        if sub == "compose":
            return _eval_docker_compose(rest, shell)
        if saw_dynamic:
            i += 1
            continue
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
            hit, git_safe_ok = _eval_git(args, seg.shell)
            if (
                hit is None
                and git_safe_ok
                and not seg.has_splat
                and not seg.has_pipe_in
                and not _has_dynamic_arg(args, seg.shell)
            ):
                seg.verified_git_safe = True
        elif cmd in _SQL_CLI_CMDS:
            hit = _eval_sql(seg)
            if (
                hit is None
                and not seg.has_splat
                and not seg.has_pipe_in
                and not seg.redirs_in
                and _sql_flags_all_known(cmd, args)
                and not _has_dynamic_arg(args, seg.shell)
                and not _has_external_sql_directive(args, seg.shell)
            ):
                seg.verified_sql_safe = True
        elif cmd == "docker":
            hit = _eval_docker(args, seg.shell)
        elif cmd == "docker-compose":
            hit = _eval_docker_compose(args, seg.shell)

        best = _pick_stricter(best, hit)

    return best
