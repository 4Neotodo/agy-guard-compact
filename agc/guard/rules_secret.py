"""Secret file read guard rule: D-SECRET (per-target independent evaluation).

Hot-path safe: only imports ntpath, re, agc.common.winpath, agc.guard.lexer.
"""

from __future__ import annotations

import ntpath
import re

from agc.common import winpath
from agc.guard import lexer

_SECRET_HIT = ("deny", "D-SECRET", "command reads sensitive credential or secret file")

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

_DIRECT_READERS = frozenset(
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
    }
)
_COPY_READERS = frozenset({"copy-item", "cp", "cpi", "copy"})
_GREP_LIKE = frozenset({"grep", "egrep", "fgrep", "rg", "ripgrep", "findstr", "find"})
_SLS_LIKE = frozenset({"sls", "select-string"})
_SED_LIKE = frozenset({"sed"})
_AWK_LIKE = frozenset({"awk", "gawk", "mawk", "nawk"})

_PS_GC_VALUE_FLAGS = frozenset(
    {
        "-totalcount",
        "-head",
        "-first",
        "-tail",
        "-last",
        "-encoding",
        "-delimiter",
        "-readcount",
        "-filter",
        "-include",
        "-exclude",
        "-credential",
        "-stream",
        "-erroraction",
        "-ea",
        "-warningaction",
        "-wa",
        "-outvariable",
        "-ov",
        "-errorvariable",
        "-ev",
    }
)

# Per-command value-taking flags for direct readers: (case_sensitive_short, lowercase_long)
_DIRECT_VAL_FLAGS_BY_CMD: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "cat": (frozenset(), _PS_GC_VALUE_FLAGS),
    "gc": (frozenset(), _PS_GC_VALUE_FLAGS),
    "get-content": (frozenset(), _PS_GC_VALUE_FLAGS),
    "type": (frozenset(), _PS_GC_VALUE_FLAGS),
    "head": (frozenset({"-n", "-c"}), frozenset({"--lines", "--bytes"})),
    "tail": (
        frozenset({"-n", "-c", "-s"}),
        frozenset({"--lines", "--bytes", "--sleep-interval", "--pid", "--max-unchanged-stats"}),
    ),
    "strings": (
        frozenset({"-n", "-t", "-e", "-s", "-w"}),
        frozenset({"--bytes", "--radix", "--encoding", "--output-separator"}),
    ),
    "bat": (
        frozenset({"-l", "-r", "-H", "-m", "-L"}),
        frozenset(
            {
                "--language",
                "--line-range",
                "--theme",
                "--style",
                "--highlight-line",
                "--map-syntax",
                "--tabs",
                "--wrap",
                "--color",
                "--decorations",
                "--paging",
                "--pager",
            }
        ),
    ),
    "nl": (
        frozenset({"-b", "-d", "-f", "-h", "-i", "-l", "-n", "-s", "-v", "-w"}),
        frozenset(
            {
                "--body-numbering",
                "--section-delimiter",
                "--footer-numbering",
                "--header-numbering",
                "--line-increment",
                "--join-blank-lines",
                "--number-format",
                "--number-separator",
                "--starting-line-number",
                "--number-width",
            }
        ),
    ),
    "format-hex": (frozenset(), frozenset({"-count", "-offset", "-encoding", "-inputobject"})),
    "fhx": (frozenset(), frozenset({"-count", "-offset", "-encoding", "-inputobject"})),
    "less": (frozenset({"-p", "-P", "-x", "-j", "-z", "-b", "-h", "-o", "-O", "-T"}), frozenset()),
    "more": (frozenset(), frozenset()),
}

_GREP_SHORT_VALUE_FLAGS = frozenset({"-A", "-B", "-C", "-m", "-g", "-t", "-T", "-j"})
_GREP_LONG_VALUE_FLAGS = frozenset(
    {
        "--max-count",
        "--after-context",
        "--before-context",
        "--context",
        "--glob",
        "--iglob",
        "--type",
        "--type-not",
        "--color",
        "--label",
        "--threads",
        "--encoding",
        "--engine",
        "--sort",
        "--sortr",
    }
)

_PS_READALL_HEAD_RE = re.compile(
    r"^\[\s*(?:System\s*\.\s*)?IO\s*\.\s*File\s*\]\s*::\s*ReadAll[A-Za-z]*\s*\(",
    re.IGNORECASE,
)
_PS_NON_FILE_PREFIXES = (
    "env:",
    "variable:",
    "function:",
    "alias:",
    "script:",
    "global:",
    "local:",
    "private:",
    "using:",
    "workflow:",
)
_ABS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_QUOTED_STR_CLEAN_RE = re.compile(
    r"""['\u2018\u2019\u201a\u201b]([^'\u2018\u2019\u201a\u201b]*)['\u2018\u2019\u201a\u201b]"""
    r"""|["\u201c\u201d\u201e\u201f]([^"\u201c\u201d\u201e\u201f]*)["\u201c\u201d\u201e\u201f]"""
    r"""|([^\s,)]+)"""
)
_CON_DEVICE_RE = re.compile(r"^(?:\\\\\.\\)?con:?$", re.IGNORECASE)


def _check_path_components(p: str, user_home: str | None) -> bool:
    if not p:
        return False
    s = p.strip().strip("\"'`\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f")
    if not s:
        return False
    # Strip Windows/PS provider prefixes like FileSystem::
    if "::" in s:
        _, _, rest = s.partition("::")
        if rest:
            s = rest
    s = s.replace("/", "\\").rstrip("\\")
    if not s:
        return False

    parts = [part.lower() for part in s.split("\\") if part and part != "."]
    if not parts:
        return False
    base = parts[-1]

    # 1. Exact secret filenames
    if base in _EXACT_SECRET_NAMES:
        return True

    # 2. .env.* (excluding safe templates) and .env* wildcards
    if base.startswith(".env.") or (base.startswith(".env") and ("*" in base or "?" in base)):
        if not any(base.endswith(suf) for suf in _SAFE_ENV_SUFFIXES):
            return True

    # 3. SSH key prefixes (excluding .pub)
    if base.startswith(("id_rsa", "id_ed25519", "id_ecdsa")):
        if not base.endswith(".pub"):
            return True

    # 4. Private key / cert extensions
    if base.endswith(_SECRET_EXTS):
        return True

    # 5. Credentials & OAuth tokens
    if base.endswith(".credentials.json"):
        return True
    if "oauth" in base and "token" in base:
        return True

    # 6. Directory + file pairs: .aws\credentials, .kube\config, .docker\config.json
    if len(parts) >= 2:
        parent = parts[-2]
        if parent == ".aws" and base == "credentials":
            return True
        if parent == ".kube" and base == "config":
            return True
        if parent == ".docker" and base == "config.json":
            return True

    # 7. .ssh\* (excluding *.pub, known_hosts, config)
    if ".ssh" in parts[:-1]:
        if not (base.endswith(".pub") or base in _SSH_SAFE_NAMES):
            return True

    # 8. %USERPROFILE%\.gemini\antigravity\daemon\hub_*.json (and matching tail segments)
    if base.startswith("hub_") and base.endswith(".json"):
        if len(parts) >= 4 and parts[-4:-1] == [".gemini", "antigravity", "daemon"]:
            return True
        if user_home:
            daemon_dir = winpath.normalize(
                ntpath.join(user_home, ".gemini", "antigravity", "daemon")
            )
            if winpath.is_within(s, daemon_dir):
                return True

    return False


def is_secret_path(
    raw_target: str,
    base_cwd: str | None,
    environ: dict[str, str],
) -> bool:
    """Return True if raw_target matches any protected secret file pattern."""
    if not raw_target or not raw_target.strip():
        return False

    ci = {k.upper(): v for k, v in environ.items() if isinstance(k, str) and isinstance(v, str)}
    user_home = ci.get("USERPROFILE") or ci.get("HOME")

    # Check raw form first (catches unexpanded $HOME\.ssh\id_rsa or .env directly)
    if _check_path_components(raw_target, user_home):
        return True

    expanded = winpath.expand_vars(raw_target.strip(), environ)
    if expanded != raw_target and _check_path_components(expanded, user_home):
        return True

    # Resolve relative target against base_cwd to catch e.g. cwd=%USERPROFILE%\.gemini + "antigravity\daemon\hub_1.json"
    if base_cwd and expanded and not _ABS_DRIVE_RE.match(expanded) and not winpath.is_unc(expanded):
        if not winpath.has_unexpanded_vars(expanded) and not winpath.is_drive_relative(expanded):
            joined = winpath.normalize(ntpath.join(base_cwd, expanded))
            if _check_path_components(joined, user_home):
                return True

    return False


def _resolve_effective_base(
    cwd_override: str | None,
    unit_base: str | None,
    environ: dict[str, str],
) -> str | None:
    if not cwd_override:
        return unit_base
    expanded = winpath.expand_vars(cwd_override.strip(), environ)
    if _ABS_DRIVE_RE.match(expanded) or winpath.is_unc(expanded):
        return winpath.normalize(expanded)
    if unit_base:
        return winpath.normalize(ntpath.join(unit_base, expanded))
    return None


def _expand_target_tokens(tok: lexer.Token, shell: str) -> list[str]:
    if shell == "ps":
        return [t.value for t in lexer.expand_ps_target_tokens(tok) if t.value.strip()]
    return [tok.value] if tok.value.strip() else []


def _collect_ps_colon_or_list_targets(
    tok: lexer.Token,
    args: list[lexer.Token],
    idx: int,
    has_colon: bool,
) -> tuple[list[str], int]:
    """Collect PowerShell -Path targets for either colon-bound or space-separated forms."""
    out: list[str] = []
    if has_colon:
        val_tok = lexer.split_ps_colon_value(tok)
        if val_tok is not None:
            out.extend(_expand_target_tokens(val_tok, "ps"))
            if (not val_tok.quoted) and val_tok.raw.rstrip().endswith(",") and idx + 1 < len(args):
                i = idx + 1
                expect_next = True
                while i < len(args) and expect_next:
                    ct = args[i]
                    if ct.raw.strip() == ",":
                        i += 1
                        continue
                    out.extend(_expand_target_tokens(ct, "ps"))
                    expect_next = (not ct.quoted) and ct.raw.rstrip().endswith(",")
                    i += 1
                    if not expect_next and i < len(args) and args[i].raw.strip() == ",":
                        expect_next = True
                        i += 1
                return out, i
            if idx + 1 < len(args) and args[idx + 1].raw.strip() == ",":
                i = idx + 2
                expect_next = True
                while i < len(args) and expect_next:
                    ct = args[i]
                    if ct.raw.strip() == ",":
                        i += 1
                        continue
                    out.extend(_expand_target_tokens(ct, "ps"))
                    expect_next = (not ct.quoted) and ct.raw.rstrip().endswith(",")
                    i += 1
                    if not expect_next and i < len(args) and args[i].raw.strip() == ",":
                        expect_next = True
                        i += 1
                return out, i
        return out, idx + 1

    if idx + 1 >= len(args):
        return out, idx + 1
    i = idx + 1
    expect_next = True
    while i < len(args) and expect_next:
        ct = args[i]
        if ct.raw.strip() == ",":
            i += 1
            continue
        out.extend(_expand_target_tokens(ct, "ps"))
        expect_next = (not ct.quoted) and ct.raw.rstrip().endswith(",")
        i += 1
        if not expect_next and i < len(args) and args[i].raw.strip() == ",":
            expect_next = True
            i += 1
    return out, i


def _any_target_secret(targets: list[str], base_cwd: str | None, environ: dict[str, str]) -> bool:
    for t in targets:
        if is_secret_path(t, base_cwd, environ):
            return True
    return False


def _extract_direct_reader_targets(seg: lexer.CommandSegment) -> list[str]:
    cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
    short_val_flags, long_val_flags = _DIRECT_VAL_FLAGS_BY_CMD.get(cmd, (frozenset(), frozenset()))
    targets: list[str] = []
    args = seg.tokens[1:]
    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not positional_only and not tok.quoted and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and not tok.quoted and seg.shell == "ps" and tok.raw.strip() == ",":
            i += 1
            continue
        if not positional_only and not tok.quoted and v.startswith("-") and len(v) > 1:
            name, sep, val = v[1:].partition(":")
            nl = name.lower()
            if seg.shell == "ps" and cmd in ("cat", "gc", "get-content", "type", "format-hex", "fhx") and (
                nl in ("p", "pa", "pat", "path", "lp", "pspath")
                or (len(nl) >= 2 and ("path".startswith(nl) or "literalpath".startswith(nl)))
            ):
                more, next_i = _collect_ps_colon_or_list_targets(tok, args, i, bool(sep))
                targets.extend(more)
                i = next_i
                continue
            if not sep and "=" not in v and (v in short_val_flags or vl in long_val_flags):
                i += 2
                continue
            i += 1
            continue
        if not positional_only and not tok.quoted and seg.shell == "cmd" and v.startswith("/"):
            i += 1
            continue
        targets.extend(_expand_target_tokens(tok, seg.shell))
        i += 1
    return targets


def _extract_grep_targets(seg: lexer.CommandSegment) -> list[str]:
    cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
    args = seg.tokens[1:]
    targets: list[str] = []
    positionals: list[str] = []
    has_explicit_pattern = False

    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not positional_only and not tok.quoted and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and not tok.quoted:
            if cmd in ("findstr", "find") and v.startswith("/"):
                if vl.startswith("/c:"):
                    has_explicit_pattern = True
                elif vl.startswith("/g:"):
                    has_explicit_pattern = True
                    targets.append(v[3:])
                elif vl.startswith("/f:"):
                    targets.append(v[3:])
                elif vl == "/c" and i + 1 < len(args):
                    has_explicit_pattern = True
                    i += 2
                    continue
                elif vl in ("/g", "/f") and i + 1 < len(args):
                    if vl == "/g":
                        has_explicit_pattern = True
                    targets.append(args[i + 1].value)
                    i += 2
                    continue
                elif vl == "/d" and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue

            if v.startswith("-") and len(v) > 1:
                if v == "-e" or vl == "--regexp":
                    has_explicit_pattern = True
                    i += 2
                    continue
                if (v.startswith("-e") and len(v) > 2) or vl.startswith("--regexp="):
                    has_explicit_pattern = True
                    i += 1
                    continue
                if v == "-f" or vl == "--file":
                    has_explicit_pattern = True
                    if i + 1 < len(args):
                        targets.append(args[i + 1].value)
                    i += 2
                    continue
                if v.startswith("-f") and len(v) > 2:
                    has_explicit_pattern = True
                    targets.append(v[2:])
                    i += 1
                    continue
                if vl.startswith("--file="):
                    has_explicit_pattern = True
                    targets.append(v.split("=", 1)[1])
                    i += 1
                    continue
                if "=" not in v and (v in _GREP_SHORT_VALUE_FLAGS or vl in _GREP_LONG_VALUE_FLAGS):
                    i += 2
                    continue
                i += 1
                continue

        positionals.extend(_expand_target_tokens(tok, seg.shell))
        i += 1

    if has_explicit_pattern:
        targets.extend(positionals)
    elif len(positionals) >= 2:
        targets.extend(positionals[1:])
    return targets


def _extract_sls_targets(seg: lexer.CommandSegment) -> list[str]:
    args = seg.tokens[1:]
    targets: list[str] = []
    positionals: list[str] = []
    has_pattern = False

    i = 0
    while i < len(args):
        tok = args[i]
        v = tok.value
        if not tok.quoted and tok.raw.strip() == ",":
            i += 1
            continue
        if not tok.quoted and v.startswith("-") and len(v) > 1:
            name, sep, val = v[1:].partition(":")
            nl = name.lower()
            if len(nl) >= 4 and "pattern".startswith(nl):
                has_pattern = True
                i += 1 if sep else 2
                continue
            if nl in ("p", "pa", "path", "lp", "pspath") or (
                len(nl) >= 2 and ("path".startswith(nl) or "literalpath".startswith(nl))
            ):
                more, next_i = _collect_ps_colon_or_list_targets(tok, args, i, bool(sep))
                targets.extend(more)
                i = next_i
                continue
            if not sep and nl in ("encoding", "context", "include", "exclude", "culture"):
                i += 2
                continue
            i += 1
            continue

        positionals.extend(_expand_target_tokens(tok, "ps"))
        i += 1

    if has_pattern:
        targets.extend(positionals)
    elif len(positionals) >= 2:
        targets.extend(positionals[1:])
    return targets


def _extract_sed_awk_targets(seg: lexer.CommandSegment, is_sed: bool) -> list[str]:
    args = seg.tokens[1:]
    targets: list[str] = []
    positionals: list[str] = []
    has_explicit_prog = False

    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not positional_only and not tok.quoted and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and not tok.quoted and v.startswith("-") and len(v) > 1:
            if is_sed:
                if v == "-e" or vl == "--expression":
                    has_explicit_prog = True
                    i += 2
                    continue
                if (v.startswith("-e") and len(v) > 2) or vl.startswith("--expression="):
                    has_explicit_prog = True
                    i += 1
                    continue
            if v == "-f" or vl == "--file":
                has_explicit_prog = True
                if i + 1 < len(args):
                    targets.append(args[i + 1].value)
                i += 2
                continue
            if v.startswith("-f") and len(v) > 2:
                has_explicit_prog = True
                targets.append(v[2:])
                i += 1
                continue
            if vl.startswith("--file="):
                has_explicit_prog = True
                targets.append(v.split("=", 1)[1])
                i += 1
                continue
            if not is_sed and (v in ("-v", "-F") or vl in ("--assign", "--field-separator")):
                i += 2
                continue
            i += 1
            continue
        positionals.extend(_expand_target_tokens(tok, seg.shell))
        i += 1

    if has_explicit_prog:
        targets.extend(positionals)
    elif len(positionals) >= 2:
        targets.extend(positionals[1:])
    return targets


def _extract_certutil_targets(seg: lexer.CommandSegment) -> list[str]:
    args = seg.tokens[1:]
    is_read_mode = False
    targets: list[str] = []
    for tok in args:
        v = tok.value
        vl = v.lower()
        if vl.startswith(("-", "/")):
            sw = vl[1:]
            if sw in ("dump", "encode", "encodehex"):
                is_read_mode = True
            continue
        targets.append(v)
    return targets if is_read_mode else []


def _extract_copy_to_con_targets(seg: lexer.CommandSegment) -> list[str]:
    args = seg.tokens[1:]
    sources: list[str] = []
    destination: str = ""
    positionals: list[str] = []

    i = 0
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not tok.quoted and seg.shell == "ps" and tok.raw.strip() == ",":
            i += 1
            continue
        if not tok.quoted and seg.shell == "ps" and v.startswith("-") and len(v) > 1:
            name, sep, val = v[1:].partition(":")
            nl = name.lower()
            if nl in ("p", "pa", "pat", "path", "lp", "pspath") or (
                len(nl) >= 2 and ("path".startswith(nl) or "literalpath".startswith(nl))
            ):
                more, next_i = _collect_ps_colon_or_list_targets(tok, args, i, bool(sep))
                sources.extend(more)
                i = next_i
                continue
            if len(nl) >= 2 and "destination".startswith(nl):
                if sep:
                    destination = val
                    i += 1
                elif i + 1 < len(args):
                    destination = args[i + 1].value
                    i += 2
                else:
                    i += 1
                continue
            i += 1
            continue
        if not tok.quoted and seg.shell == "cmd" and v.startswith("/"):
            i += 1
            continue
        positionals.extend(_expand_target_tokens(tok, seg.shell))
        i += 1

    if not destination and len(positionals) >= 2:
        destination = positionals[-1]
        sources.extend(positionals[:-1])
    elif destination:
        sources.extend(positionals)

    if destination and _CON_DEVICE_RE.match(destination.strip()):
        return sources
    return []


def _check_ps_var_path(
    inner: str,
    base_cwd: str | None,
    environ: dict[str, str],
) -> bool:
    s = inner.strip()
    if not s:
        return False
    low = s.lower()
    if any(low.startswith(pref) for pref in _PS_NON_FILE_PREFIXES):
        return False
    return is_secret_path(s, base_cwd, environ)


def _match_ps_readall_at(
    raw_text: str,
    start: int,
    base_cwd: str | None,
    environ: dict[str, str],
) -> tuple[bool, int]:
    """Check if raw_text[start:] begins an unquoted [IO.File]::ReadAll*(...) reading a secret."""
    n = len(raw_text)
    head_chars: list[str] = []
    j = start
    limit = min(n, start + 128)
    paren_pos = -1
    while j < limit:
        ch = raw_text[j]
        if ch == "`" and j + 1 < n:
            head_chars.append(raw_text[j + 1])
            j += 2
            continue
        head_chars.append(ch)
        if ch == "(":
            paren_pos = j
            break
        if ch in ("\n", "\r", ";") or ch in lexer.PS_QUOTE_CHARS:
            break
        j += 1

    if paren_pos == -1:
        return False, start + 1
    if not _PS_READALL_HEAD_RE.match("".join(head_chars)):
        return False, start + 1

    end_paren = lexer._find_matching_delim(raw_text, paren_pos, "(", ")", "ps")
    if end_paren == -1:
        return False, paren_pos + 1

    arg_body = raw_text[paren_pos + 1 : end_paren]
    for qm in _QUOTED_STR_CLEAN_RE.finditer(arg_body):
        cand = (
            qm.group(1)
            if qm.group(1) is not None
            else (qm.group(2) if qm.group(2) is not None else qm.group(3))
        )
        if cand and is_secret_path(cand, base_cwd, environ):
            return True, end_paren + 1
    return False, end_paren + 1


def _check_ps_expression_readers(
    raw_text: str,
    base_cwd: str | None,
    environ: dict[str, str],
) -> bool:
    """Scan PowerShell code for [IO.File]::ReadAll* and ${path} while skipping literals and comments."""
    n = len(raw_text)
    i = 0
    in_sq = False
    in_dq = False

    while i < n:
        ch = raw_text[i]
        if in_sq:
            if ch in lexer.PS_SINGLE_QUOTES:
                if i + 1 < n and raw_text[i + 1] in lexer.PS_SINGLE_QUOTES:
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue

        if in_dq:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == "$" and i + 1 < n and raw_text[i + 1] == "{":
                end_b = raw_text.find("}", i + 2)
                if end_b != -1:
                    if _check_ps_var_path(raw_text[i + 2 : end_b], base_cwd, environ):
                        return True
                    i = end_b + 1
                    continue
            if ch in lexer.PS_DOUBLE_QUOTES:
                if i + 1 < n and raw_text[i + 1] in lexer.PS_DOUBLE_QUOTES:
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        # Outside quotes: skip comments (# ... and <# ... #>)
        if ch == "#" and (
            i == 0
            or raw_text[i - 1].isspace()
            or raw_text[i - 1] in (";", "|", "&", "(", "{")
        ):
            nl = raw_text.find("\n", i)
            if nl == -1:
                break
            i = nl + 1
            continue
        if ch == "<" and i + 1 < n and raw_text[i + 1] == "#":
            end_c = raw_text.find("#>", i + 2)
            if end_c == -1:
                break
            i = end_c + 2
            continue

        if ch == "`" and i + 1 < n:
            i += 2
            continue
        if ch in lexer.PS_SINGLE_QUOTES:
            in_sq = True
            i += 1
            continue
        if ch in lexer.PS_DOUBLE_QUOTES:
            in_dq = True
            i += 1
            continue

        # 1. [IO.File]::ReadAll* / [System.IO.File]::ReadAll*
        if ch == "[":
            hit, next_i = _match_ps_readall_at(raw_text, i, base_cwd, environ)
            if hit:
                return True
            i = next_i
            continue

        # 2. PowerShell provider variable syntax: ${.env}, ${C:\proj\.env}, ${filesystem::C:\...}
        if ch == "$" and i + 1 < n and raw_text[i + 1] == "{":
            end_b = raw_text.find("}", i + 2)
            if end_b != -1:
                if _check_ps_var_path(raw_text[i + 2 : end_b], base_cwd, environ):
                    return True
                i = end_b + 1
                continue

        i += 1

    return False


def evaluate(
    plan: lexer.ExpandedPlan,
    unit_base: str | None,
    environ: dict[str, str],
) -> tuple[str, str, str] | None:
    """Evaluate D-SECRET across all expanded segments, redirections, and PS expression readers."""
    for seg in plan.segments:
        eff_base = _resolve_effective_base(seg.cwd_override, unit_base, environ)

        # Input redirection targets (< .env)
        if seg.redirs_in and _any_target_secret(seg.redirs_in, eff_base, environ):
            return _SECRET_HIT

        if not seg.tokens:
            continue
        cmd = lexer.normalize_cmd_name(seg.tokens[0].value)

        targets: list[str] = []
        if cmd in _DIRECT_READERS:
            targets = _extract_direct_reader_targets(seg)
        elif cmd in _GREP_LIKE:
            targets = _extract_grep_targets(seg)
        elif cmd in _SLS_LIKE:
            targets = _extract_sls_targets(seg)
        elif cmd in _SED_LIKE:
            targets = _extract_sed_awk_targets(seg, is_sed=True)
        elif cmd in _AWK_LIKE:
            targets = _extract_sed_awk_targets(seg, is_sed=False)
        elif cmd == "certutil":
            targets = _extract_certutil_targets(seg)
        elif cmd in _COPY_READERS:
            targets = _extract_copy_to_con_targets(seg)

        if targets and _any_target_secret(targets, eff_base, environ):
            return _SECRET_HIT

    # PowerShell expression readers: [IO.File]::ReadAll* and ${path}
    for raw_text, shell, cwd_override in plan.raw_texts:
        if shell == "ps":
            eff_base = _resolve_effective_base(cwd_override, unit_base, environ)
            if _check_ps_expression_readers(raw_text, eff_base, environ):
                return _SECRET_HIT

    return None
