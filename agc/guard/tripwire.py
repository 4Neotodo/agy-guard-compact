"""Conservative fallback tripwire layer (A-TRIP).

Lazily imported ONLY after exact analysis returns 0-byte passthrough (None).
NEVER emits deny; ONLY emits force_ask with rule ID A-TRIP when an uncovered
command segment matches one of the 5 high-risk intent token pairs.

Hot-path safe: only imports re and agc.guard.lexer.
"""

from __future__ import annotations

import re

from agc.guard import lexer

_TRIP_HIT = (
    "force_ask",
    "A-TRIP",
    "unparsed or wrapped command matches high-risk intent pattern",
)

_UNICODE_TRANS = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201a": "'",
        "\u201b": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u201e": '"',
        "\u201f": '"',
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2015": "-",
        "\u2212": "-",
        "\u00a0": " ",
        "\u1680": " ",
        "\u2000": " ",
        "\u2001": " ",
        "\u2002": " ",
        "\u2003": " ",
        "\u2004": " ",
        "\u2005": " ",
        "\u2006": " ",
        "\u2007": " ",
        "\u2008": " ",
        "\u2009": " ",
        "\u200a": " ",
        "\u202f": " ",
        "\u205f": " ",
        "\u3000": " ",
        "\v": " ",
        "\f": " ",
        "\u0085": "\n",
        "\u2028": "\n",
        "\u2029": "\n",
    }
)

_SAFE_PRINT_CMDS = frozenset({"echo", "write-output", "write-host", "printf"})

_EXACT_DELETE_CMDS = frozenset(
    {"remove-item", "ri", "rm", "rmdir", "rd", "del", "erase", "robocopy"}
)
_CMD_EXACT_DELETE_CMDS = frozenset({"rmdir", "rd", "del", "erase", "robocopy"})
_PS_ONLY_DELETE_CMDS = frozenset({"remove-item", "ri", "rm"})
_EXACT_SECRET_CMDS = frozenset(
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
_SQL_CLIENTS = frozenset(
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

_TRIP_SECRET_VERBS = frozenset(
    {
        "gc",
        "get-content",
        "type",
        "cat",
        "more",
        "less",
        "head",
        "tail",
        "nl",
        "bat",
        "sed",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "strings",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ripgrep",
        "sls",
        "select-string",
        "findstr",
        "find",
        "format-hex",
        "fhx",
        "certutil",
        "readalltext",
        "readalllines",
        "readallbytes",
    }
)
_TRIP_DELETE_VERBS = frozenset(
    {
        "ri",
        "remove-item",
        "rm",
        "rd",
        "rmdir",
        "del",
        "erase",
        "rmtree",
        "rmsync",
        "rimraf",
        "robocopy",
    }
)
_INHERENT_RECURSE_VERBS = frozenset({"rmtree", "rimraf"})

_SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".schema", ".dist")
_SSH_SAFE_NAMES = frozenset({"known_hosts", "config"})
_EXACT_SECRET_NAMES = frozenset(
    {
        ".env",
        ".modal.toml",
        "oauth_creds.json",
        "application_default_credentials.json",
        ".git-credentials",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
    }
)
_SECRET_EXTS = (".ppk", ".pem", ".key", ".pfx", ".p12")

_BACKTICK_WORD_RE = re.compile(r"`(?=[A-Za-z0-9_./\\-])")
_TOKEN_SPLIT_RE = re.compile(r"""[\s;|&(){}\[\],'"`]+""")
_SHORT_RM_REC_RE = re.compile(r"^-[rfivdRFIVD]{2,6}$")
_SHORT_GIT_CLEAN_F_RE = re.compile(r"^-[A-Za-z]*f[A-Za-z]*$")
_SHORT_GIT_PUSH_FD_RE = re.compile(r"^-[A-Za-z]*[fd][A-Za-z]*$")
_DANGEROUS_SQL_RE = re.compile(
    r"\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE(?:\s+TABLE)?)\b",
    re.IGNORECASE,
)
_PURE_CLI_FLAG_RE = re.compile(r"^--?[A-Za-z0-9_-]+$")
_READALL_RE = re.compile(r"(?i)\bReadAll(?:Text|Lines|Bytes)\b")


def normalize_for_tripwire(text: str) -> str:
    """Normalize raw text exclusively for tripwire scanning.

    Converts Unicode curly quotes, dashes, and non-ASCII spaces to ASCII equivalents,
    and strips <# ... #> block comments and non-quoted # ... line comments.
    """
    if not text:
        return ""
    s = text.translate(_UNICODE_TRANS)
    if "<#" not in s and "#" not in s:
        return s

    out: list[str] = []
    n = len(s)
    i = 0
    in_sq = False
    in_dq = False
    while i < n:
        ch = s[i]
        if in_sq:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                out.append(ch)
                out.append(s[i + 1])
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                if i + 1 < n and s[i + 1] == '"':
                    out.append('"')
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "`" and i + 1 < n:
            out.append(ch)
            out.append(s[i + 1])
            i += 2
            continue
        if ch == "<" and i + 1 < n and s[i + 1] == "#":
            end_c = s.find("#>", i + 2)
            if end_c == -1:
                break
            out.append(" ")
            i = end_c + 2
            continue
        if ch == "#" and (
            i == 0 or s[i - 1].isspace() or s[i - 1] in (";", "|", "&", "(", "{")
        ):
            nl = s.find("\n", i + 1)
            out.append(" ")
            if nl == -1:
                break
            i = nl + 1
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
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_cmd_basename(raw_tok: str) -> str:
    s = raw_tok.strip().strip("\"'")
    if not s:
        return ""
    if "::" in s:
        s = s.rsplit("::", 1)[-1]
    s = s.replace("/", "\\")
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    low = s.lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if low.endswith(ext) and len(low) > len(ext):
            low = low[: -len(ext)]
            break
    return low


def _is_tripwire_secret_path(raw_tok: str) -> bool:
    if not raw_tok:
        return False
    s = raw_tok.strip().strip("\"'()[]{};,")
    if not s:
        return False
    if "::" in s:
        _, _, rest = s.partition("::")
        if rest:
            s = rest
    elif s.startswith("-") and ":" in s:
        _, _, rest = s.partition(":")
        if rest:
            s = rest.strip("\"'")
    elif s.startswith("--") and "=" in s:
        _, _, rest = s.partition("=")
        if rest:
            s = rest.strip("\"'")
    elif s.startswith("-f") and len(s) > 2:
        s = s[2:]

    s = s.replace("/", "\\").rstrip("\\")
    if not s:
        return False
    parts = [part.lower() for part in s.split("\\") if part and part != "."]
    if not parts:
        return False
    base = parts[-1]

    if base in _EXACT_SECRET_NAMES:
        return True
    if base.startswith(".env.") or (base.startswith(".env") and ("*" in base or "?" in base)):
        if not any(base.endswith(suf) for suf in _SAFE_ENV_SUFFIXES):
            return True
    if base.startswith(("id_rsa", "id_ed25519", "id_ecdsa")):
        if not base.endswith(".pub"):
            return True
    if base.endswith(_SECRET_EXTS):
        return True
    if base.endswith(".credentials.json"):
        return True
    if "oauth" in base and "token" in base:
        return True
    if len(parts) >= 2:
        parent = parts[-2]
        if parent == ".aws" and base == "credentials":
            return True
        if parent == ".kube" and base == "config":
            return True
        if parent == ".docker" and base == "config.json":
            return True
    if ".ssh" in parts[:-1]:
        if not (base.endswith(".pub") or base in _SSH_SAFE_NAMES):
            return True
    if base.startswith("hub_") and base.endswith(".json"):
        if len(parts) >= 4 and parts[-4:-1] == [".gemini", "antigravity", "daemon"]:
            return True
    return False


def _sanitize_sql(sql: str) -> str:
    """Strip SQL comments and mask balanced single-quoted SQL string literals (fail-safe on \\')."""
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
    return bool(_DANGEROUS_SQL_RE.search(_sanitize_sql(text)))


def _is_recurse_flag_token(tok: str) -> bool:
    tl = tok.lower()
    if tl.startswith("-"):
        if tl == "--recursive":
            return True
        if tl in ("-mir", "-purge"):
            return True
        body = tl[1:]
        name, sep, val = body.partition(":")
        if name == "r" or (len(name) >= 2 and "recurse".startswith(name)):
            if sep and val in ("$false", "false", "0"):
                return False
            return True
        if not sep and _SHORT_RM_REC_RE.match(tok) and ("r" in tok[1:] or "R" in tok[1:]):
            return True
        return False
    if tl.startswith("/"):
        parts = [p for p in tl.split("/") if p]
        for p in parts:
            if p in ("s", "mir", "purge"):
                return True
        return False
    if tl == "recursive" or tl.startswith("recursive:"):
        return not tl.endswith((":false", ":$false", ":0"))
    return False


def _split_words(norm_text: str) -> list[str]:
    clean = _BACKTICK_WORD_RE.sub("", norm_text)
    return [w for w in _TOKEN_SPLIT_RE.split(clean) if w]


def _check_cat1_secret(norm_text: str, words: list[str]) -> bool:
    has_verb = bool(_READALL_RE.search(norm_text))
    if not has_verb:
        for w in words:
            base = _strip_cmd_basename(w)
            if base in _TRIP_SECRET_VERBS:
                has_verb = True
                break
    if not has_verb:
        return False
    for w in words:
        if _is_tripwire_secret_path(w):
            return True
    return False


def _check_cat2_delete(words: list[str]) -> bool:
    has_verb = False
    has_inherent_rec = False
    has_flag = False
    for w in words:
        wl = w.lower()
        # Handle spaceless cmd switches like rd/s/q, rmdir/s, del/f/s/q
        if "/" in w and not w.startswith(("/", "\\", ".")) and ":" not in w:
            parts = w.split("/")
            head_base = _strip_cmd_basename(parts[0])
            if head_base in _TRIP_DELETE_VERBS:
                has_verb = True
                for sw in parts[1:]:
                    if sw.lower() in ("s", "mir", "purge"):
                        has_flag = True
                continue
        # Handle dotted call like shutil.rmtree or fs.rmSync
        if "." in w and not w.startswith(("-", "/")):
            tail = w.rsplit(".", 1)[-1].lower()
            if tail in _TRIP_DELETE_VERBS:
                has_verb = True
                if tail in _INHERENT_RECURSE_VERBS:
                    has_inherent_rec = True
                continue
        base = _strip_cmd_basename(w)
        if base in _TRIP_DELETE_VERBS:
            has_verb = True
            if base in _INHERENT_RECURSE_VERBS:
                has_inherent_rec = True
            continue
        if _is_recurse_flag_token(w):
            has_flag = True
    return has_verb and (has_flag or has_inherent_rec)


def _check_cat3_git_push(words: list[str]) -> bool:
    git_idx = -1
    for i, w in enumerate(words):
        if _strip_cmd_basename(w) == "git":
            git_idx = i
            break
    if git_idx == -1:
        return False
    push_idx = -1
    for i in range(git_idx + 1, len(words)):
        if words[i].lower() == "push":
            push_idx = i
            break
    if push_idx == -1:
        return False
    for w in words[push_idx + 1 :]:
        wl = w.lower()
        if wl in ("--force", "--force-with-lease", "--force-if-includes", "--mirror", "--delete"):
            return True
        if wl.startswith("--force-with-lease="):
            return True
        if w.startswith("-") and not w.startswith("--") and _SHORT_GIT_PUSH_FD_RE.match(w):
            return True
        if w.startswith("+") and len(w) >= 2 and (w[1].isalnum() or w[1] in "_./@-"):
            return True
        if w.startswith(":") and len(w) >= 2 and (w[1].isalnum() or w[1] in "_./-"):
            return True
    return False


def _check_cat4_git_destructive(words: list[str]) -> bool:
    git_idx = -1
    for i, w in enumerate(words):
        if _strip_cmd_basename(w) == "git":
            git_idx = i
            break
    if git_idx == -1:
        return False
    for i in range(git_idx + 1, len(words)):
        wl = words[i].lower()
        if wl == "reset":
            for w in words[i + 1 :]:
                if w.lower() == "--hard":
                    return True
        elif wl == "clean":
            for w in words[i + 1 :]:
                if w.lower() == "--force" or (
                    w.startswith("-") and not w.startswith("--") and _SHORT_GIT_CLEAN_F_RE.match(w)
                ):
                    return True
    return False


def _check_sql_tokens_after_client(toks: list[lexer.Token]) -> bool:
    sql_idx = -1
    for idx, tok in enumerate(toks):
        if _strip_cmd_basename(tok.value) in _SQL_CLIENTS:
            sql_idx = idx
            break
    if sql_idx == -1:
        return False
    for tok in toks[sql_idx + 1 :]:
        v = tok.value
        if not v:
            continue
        if v.startswith("-"):
            if _PURE_CLI_FLAG_RE.match(v):
                continue
            if "=" in v:
                _, _, rhs = v.partition("=")
                if rhs and _has_dangerous_sql(rhs):
                    return True
            if ":" in v:
                _, _, rhs = v.partition(":")
                if rhs and _has_dangerous_sql(rhs):
                    return True
            if not v.startswith("--") and len(v) > 2 and v[1] in ("c", "e", "Q", "q", "E"):
                if _has_dangerous_sql(v[2:]):
                    return True
            if _has_dangerous_sql(v):
                return True
            continue
        if _has_dangerous_sql(v):
            return True
    return False


def _extract_piped_sql_payload(prev_raw: str, shell: str) -> str:
    """Extract emitted SQL text from an upstream echo/write-output/printf command when piped."""
    if not prev_raw:
        return ""
    if shell == "cmd":
        toks, _ = lexer.tokenize_cmd(prev_raw)
    elif shell == "posix":
        toks, _ = lexer.tokenize_posix(prev_raw)
    else:
        toks, _ = lexer.tokenize_ps(prev_raw)
    if toks:
        cname = lexer.normalize_cmd_name(toks[0].value)
        if cname in _SAFE_PRINT_CMDS and len(toks) >= 2:
            return " ".join(t.value for t in toks[1:])
    return prev_raw


def _check_cat5_sql(
    seg_tokens: list[lexer.Token],
    norm_text: str,
    words: list[str],
    *,
    has_pipe_in: bool = False,
    prev_raw: str = "",
    shell: str = "ps",
) -> bool:
    if not any(_strip_cmd_basename(w) in _SQL_CLIENTS for w in words):
        return False
    # Check piped SQL payload (e.g. `echo "DROP TABLE users" | xrun psql`)
    if has_pipe_in and prev_raw:
        piped_sql = _extract_piped_sql_payload(prev_raw, shell)
        if _has_dangerous_sql(piped_sql):
            return True
    # Prefer shell-tokenized arguments so shell single quotes around SQL payloads are unwrapped
    # while SQL single-quoted string literals inside the SQL payload remain masked.
    if seg_tokens:
        if _check_sql_tokens_after_client(seg_tokens):
            return True
        # Also inspect nested quoted strings containing a SQL client invocation (e.g. xrun "psql -c 'DROP ...'")
        for tok in seg_tokens:
            if tok.quoted and any(_strip_cmd_basename(w) in _SQL_CLIENTS for w in _split_words(tok.value)):
                inner_toks, _ = lexer.tokenize_ps(normalize_for_tripwire(tok.value))
                if _check_sql_tokens_after_client(inner_toks):
                    return True
        return False
    toks, _ = lexer.tokenize_ps(norm_text)
    return _check_sql_tokens_after_client(toks)


def _scan_text_and_tokens(
    raw_text: str,
    seg_tokens: list[lexer.Token],
    covered: set[int],
    *,
    has_pipe_in: bool = False,
    prev_raw: str = "",
    shell: str = "ps",
) -> set[int]:
    norm = normalize_for_tripwire(raw_text)
    if not norm.strip():
        return set()
    words = _split_words(norm)
    if not words:
        return set()

    hits: set[int] = set()
    if 1 not in covered and _check_cat1_secret(norm, words):
        hits.add(1)
    if 2 not in covered and _check_cat2_delete(words):
        hits.add(2)
    if 3 not in covered and _check_cat3_git_push(words):
        hits.add(3)
    if 4 not in covered and _check_cat4_git_destructive(words):
        hits.add(4)
    if 5 not in covered and _check_cat5_sql(
        seg_tokens,
        norm,
        words,
        has_pipe_in=has_pipe_in,
        prev_raw=prev_raw,
        shell=shell,
    ):
        hits.add(5)
    return hits


_PURE_READ_OR_SEARCH_CMDS = frozenset(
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
        "certutil",
        "copy-item",
        "cp",
        "cpi",
        "copy",
    }
)
_GIT_INJECTABLE_FLAGS = frozenset(
    {"-c", "--config-env", "--exec", "--receive-pack", "--upload-pack"}
)


def _git_has_injectable_flag(tokens: list[lexer.Token]) -> bool:
    for tok in tokens[1:]:
        v = tok.value
        vl = v.lower()
        if v == "--":
            break
        if vl in _GIT_INJECTABLE_FLAGS:
            return True
        if v.startswith("-c") and len(v) > 2:
            return True
        if vl.startswith(("--config-env=", "--exec=", "--receive-pack=", "--upload-pack=")):
            return True
    return False


def _has_cmd_unquoted_ps_syntax(raw: str) -> bool:
    """Return True if raw contains PowerShell control syntax (;, $(, @(, {) outside cmd double quotes."""
    n = len(raw)
    i = 0
    in_dq = False
    while i < n:
        ch = raw[i]
        if in_dq:
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "^" and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch in (";", "{"):
            return True
        if ch in ("$", "@") and i + 1 < n and raw[i + 1] == "(":
            return True
        i += 1
    return False


def _collect_plan_hits(plan: lexer.ExpandedPlan) -> list[tuple[lexer.CommandSegment, set[int]]]:
    """Return list of (segment, hit_categories) for every uncovered segment triggering A-TRIP."""
    hits: list[tuple[lexer.CommandSegment, set[int]]] = []
    for seg in plan.segments:
        if seg.expanded_wrapper:
            continue
        cmd = lexer.normalize_cmd_name(seg.tokens[0].value) if seg.tokens else ""
        if cmd in _SAFE_PRINT_CMDS:
            continue

        covered: set[int] = set()
        if seg.shell == "ps" and cmd in _EXACT_DELETE_CMDS:
            covered.update((1, 2, 3, 4, 5))
        elif seg.shell == "cmd" and cmd in _CMD_EXACT_DELETE_CMDS:
            covered.update((1, 2, 3, 4, 5))
        elif seg.shell == "posix" and cmd == "rm":
            covered.update((1, 2, 3, 4, 5))
        elif seg.verified_inline_delete:
            covered.add(2)
        if cmd in _PURE_READ_OR_SEARCH_CMDS:
            covered.update((1, 2, 3, 4, 5))
        elif cmd in _EXACT_SECRET_CMDS:
            covered.add(1)
        if cmd == "git":
            if _git_has_injectable_flag(seg.tokens):
                covered.update((3, 4))
            else:
                covered.update((1, 2, 3, 4, 5))
        if cmd in _SQL_CLIENTS:
            covered.add(5)

        if len(covered) >= 5:
            continue
        seg_hits = _scan_text_and_tokens(
            seg.raw,
            seg.tokens,
            covered,
            has_pipe_in=seg.has_pipe_in,
            prev_raw=seg.prev_raw,
            shell=seg.shell,
        )
        if seg_hits:
            hits.append((seg, seg_hits))
    return hits


def _cmd_plan_excuses_ps_hit(ps_seg: lexer.CommandSegment, cmd_plan: lexer.ExpandedPlan) -> bool:
    """Return True iff cmd_plan legitimately parsed & verified a cmd-only construct in ps_seg."""
    if not ps_seg.tokens:
        return False
    # If cmd_plan swallowed unquoted PS control syntax (e.g. ';', '$(', '{'), it cannot excuse ps_plan.
    for cseg in cmd_plan.segments:
        if not cseg.expanded_wrapper and _has_cmd_unquoted_ps_syntax(cseg.raw):
            return False

    raw0 = ps_seg.tokens[0].value
    cmd0 = lexer.normalize_cmd_name(raw0)

    # 1. cmd IF / FOR control flow expanded & verified safe by cmd_plan
    if cmd0 in ("if", "for"):
        return any(
            cs.shell == "cmd"
            and cs.expanded_wrapper
            and cs.tokens
            and lexer.normalize_cmd_name(cs.tokens[0].value) == cmd0
            for cs in cmd_plan.segments
        )

    # 2. cmd spaceless delete switch (e.g. rd/s/q .\dist) or caret-escaped cmd delete (r^d /s /q .\dist)
    if ("/" in raw0 and not raw0.startswith(("/", "\\", ".")) and ":" not in raw0) or "^" in ps_seg.tokens[0].raw:
        head = raw0.split("/", 1)[0].replace("^", "")
        head_norm = lexer.normalize_cmd_name(head)
        if head_norm in _CMD_EXACT_DELETE_CMDS:
            return any(
                cs.shell == "cmd"
                and cs.tokens
                and lexer.normalize_cmd_name(cs.tokens[0].value) == head_norm
                for cs in cmd_plan.segments
            )

    return False


def _cmd_prefix_before_semicolon(raw: str) -> str:
    """Return the portion of a cmd segment before its first unquoted ';'."""
    n = len(raw)
    i = 0
    in_dq = False
    while i < n:
        ch = raw[i]
        if in_dq:
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "^" and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == ";":
            return raw[:i]
        i += 1
    return raw


def _count_ps_single_quotes_outside_dq(raw: str) -> int:
    """Count PowerShell single-quote chars outside double quotes (odd implies split inside PS '...')."""
    count = 0
    in_dq = False
    for ch in raw:
        if in_dq:
            if ch in lexer.PS_DOUBLE_QUOTES:
                in_dq = False
            continue
        if ch in lexer.PS_DOUBLE_QUOTES:
            in_dq = True
            continue
        if ch in lexer.PS_SINGLE_QUOTES:
            count += 1
    return count


def _cmd_plan_split_inside_ps_single_quote(cmd_plan: lexer.ExpandedPlan) -> bool:
    """Return True if cmd.exe split the command across '&'/'|' inside a PowerShell single-quoted string."""
    if len(cmd_plan.segments) < 2:
        return False
    for seg in cmd_plan.segments:
        if not seg.expanded_wrapper and (_count_ps_single_quotes_outside_dq(seg.raw) % 2 == 1):
            return True
    return False


def _ps_plan_excuses_cmd_hit(
    cmd_seg: lexer.CommandSegment,
    ps_plan: lexer.ExpandedPlan,
    cmd_plan: lexer.ExpandedPlan,
) -> bool:
    """Return True iff ps_plan legitimately parsed & verified a PS-native construct in cmd_seg."""
    if not cmd_seg.tokens:
        return False
    # Never excuse if cmd split inside a PowerShell single-quoted string (e.g. `echo 'a & xrun gc .env '; echo b`)
    # or split into more segments than ps_plan!
    if _cmd_plan_split_inside_ps_single_quote(cmd_plan):
        return False
    if len(cmd_plan.segments) > len(ps_plan.segments):
        return False

    raw0 = cmd_seg.tokens[0].value
    cmd0 = lexer.normalize_cmd_name(raw0)

    # 1. PowerShell-only delete cmdlets/aliases (Remove-Item / ri / rm) ONLY if ps_plan actually parsed that cmd
    if cmd0 in _PS_ONLY_DELETE_CMDS:
        return any(
            ps.shell == "ps"
            and ps.tokens
            and lexer.normalize_cmd_name(ps.tokens[0].value) == cmd0
            for ps in ps_plan.segments
        )

    # 2. Unquoted PS syntax swallowed by cmd (e.g. '$a = 1; Remove-Item -Recurse .\dist\*'):
    #    ONLY excuse if the prefix BEFORE the first ';' does NOT itself trigger A-TRIP!
    if _has_cmd_unquoted_ps_syntax(cmd_seg.raw):
        head = _cmd_prefix_before_semicolon(cmd_seg.raw).strip()
        if not head:
            return True
        head_toks, _ = lexer.tokenize_cmd(head)
        if not _scan_text_and_tokens(head, head_toks, set(), shell="cmd"):
            return True
        return False

    # 3. PS variable/assignment/call/return syntax verified safe by ps_plan
    if raw0.startswith(("$", "&", ".")) or cmd0 == "return":
        return True

    return False


def _paired_inline_cli_excuses(seg: lexer.CommandSegment, plan: lexer.ExpandedPlan) -> bool:
    """Handle dual ps+cmd segments co-located inside one plan by agy-fast --cli expansion."""
    if not seg.tokens:
        return False
    cmd0 = lexer.normalize_cmd_name(seg.tokens[0].value)
    if seg.shell == "cmd" and cmd0 in _PS_ONLY_DELETE_CMDS:
        return any(
            other.shell == "ps"
            and other.tokens
            and lexer.normalize_cmd_name(other.tokens[0].value) == cmd0
            and other.raw.strip() == seg.raw.strip()
            for other in plan.segments
        )
    if seg.shell == "ps" and cmd0 in ("if", "for"):
        return any(
            other.shell == "cmd"
            and other.expanded_wrapper
            and other.tokens
            and lexer.normalize_cmd_name(other.tokens[0].value) == cmd0
            and other.raw.strip() == seg.raw.strip()
            for other in plan.segments
        )
    return False


def evaluate_plan(plan: lexer.ExpandedPlan, raw_unit_text: str) -> tuple[str, str, str] | None:
    """Evaluate A-TRIP over uncovered segments of an ExpandedPlan whose exact rules returned None."""
    if not plan.segments:
        if _scan_text_and_tokens(raw_unit_text, [], set()):
            return _TRIP_HIT
        return None
    for seg, _ in _collect_plan_hits(plan):
        if not _paired_inline_cli_excuses(seg, plan):
            return _TRIP_HIT
    return None


def evaluate_plans(
    plans: list[lexer.ExpandedPlan],
    raw_unit_text: str,
) -> tuple[str, str, str] | None:
    """Evaluate A-TRIP across one or more shell parses (e.g. ps+cmd for agy-fast).

    In dual-shell mode, a hit in one shell is NEVER blindly suppressed by the other shell
    swallowing unsplit syntax (e.g. cmd ignoring ';' in 'echo ok; xrun gc .env'); it is only
    excused when the other shell genuinely parsed and verified a shell-specific construct.
    """
    if not plans:
        return _TRIP_HIT if _scan_text_and_tokens(raw_unit_text, [], set()) else None
    if len(plans) == 1:
        return evaluate_plan(plans[0], raw_unit_text)

    ps_plan = plans[0]
    cmd_plan = plans[1]

    if not ps_plan.segments and not cmd_plan.segments:
        return _TRIP_HIT if _scan_text_and_tokens(raw_unit_text, [], set()) else None

    ps_hits = _collect_plan_hits(ps_plan)
    cmd_hits = _collect_plan_hits(cmd_plan)

    if not ps_hits and not cmd_hits:
        return None
    if ps_hits and cmd_hits:
        return _TRIP_HIT

    if ps_hits and not cmd_hits:
        for ps_seg, _ in ps_hits:
            if not _cmd_plan_excuses_ps_hit(ps_seg, cmd_plan):
                return _TRIP_HIT
        return None

    # cmd_hits and not ps_hits
    for cmd_seg, _ in cmd_hits:
        if not _ps_plan_excuses_cmd_hit(cmd_seg, ps_plan, cmd_plan):
            return _TRIP_HIT
    return None
