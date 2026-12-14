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

_PS_GC_BOOL_FLAGS = frozenset(
    {
        "-raw",
        "-wait",
        "-force",
        "-asbytestream",
        "-nonewline",
        "-verbose",
        "-vb",
        "-debug",
        "-db",
        "-whatif",
        "-wi",
        "-confirm",
        "-cf",
        "-usetransaction",
    }
)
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
        "-informationaction",
        "-infa",
        "-outvariable",
        "-ov",
        "-errorvariable",
        "-ev",
        "-warningvariable",
        "-wv",
        "-informationvariable",
        "-iv",
        "-outbuffer",
        "-ob",
        "-pipelinevariable",
        "-pv",
        "-progressaction",
    }
)

# Per-command closed known-flag tables for direct readers:
# (short_bool_chars, short_val_chars, long_bool_lower, long_val_lower)
_DIRECT_FLAGS_BY_CMD: dict[
    str, tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]
] = {
    "cat": (
        frozenset("AbeEnstTuv"),
        frozenset(),
        _PS_GC_BOOL_FLAGS
        | frozenset(
            {
                "--show-all",
                "--number-nonblank",
                "--show-ends",
                "--number",
                "--squeeze-blank",
                "--show-tabs",
                "--show-nonprinting",
                "--help",
                "--version",
            }
        ),
        _PS_GC_VALUE_FLAGS,
    ),
    "gc": (frozenset(), frozenset(), _PS_GC_BOOL_FLAGS, _PS_GC_VALUE_FLAGS),
    "get-content": (frozenset(), frozenset(), _PS_GC_BOOL_FLAGS, _PS_GC_VALUE_FLAGS),
    "type": (frozenset(), frozenset(), _PS_GC_BOOL_FLAGS, _PS_GC_VALUE_FLAGS),
    "head": (
        frozenset("qvz"),
        frozenset("nc"),
        frozenset({"--quiet", "--silent", "--verbose", "--zero-terminated", "--help", "--version"}),
        frozenset({"--lines", "--bytes"}),
    ),
    "tail": (
        frozenset("fFqvz"),
        frozenset("ncs"),
        frozenset(
            {
                "--follow",
                "--retry",
                "--quiet",
                "--silent",
                "--verbose",
                "--zero-terminated",
                "--help",
                "--version",
            }
        ),
        frozenset({"--lines", "--bytes", "--sleep-interval", "--pid", "--max-unchanged-stats"}),
    ),
    "strings": (
        frozenset("afov"),
        frozenset("ntesw"),
        frozenset({"--all", "--print-file-name", "--help", "--version"}),
        frozenset({"--bytes", "--radix", "--encoding", "--output-separator"}),
    ),
    "bat": (
        frozenset("npAuSdhV"),
        frozenset("lrHmL"),
        frozenset(
            {
                "--number",
                "--plain",
                "--show-all",
                "--unbuffered",
                "--diff",
                "--list-languages",
                "--list-themes",
                "--help",
                "--version",
            }
        ),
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
            }
        ),
    ),
    "nl": (
        frozenset("p"),
        frozenset("bdfhilnsvw"),
        frozenset({"--no-renumber", "--help", "--version"}),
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
    "format-hex": (
        frozenset(),
        frozenset(),
        frozenset({"-raw", "-verbose", "-vb", "-debug", "-db"}),
        frozenset(
            {
                "-count",
                "-offset",
                "-encoding",
                "-inputobject",
                "-erroraction",
                "-ea",
                "-warningaction",
                "-wa",
            }
        ),
    ),
    "fhx": (
        frozenset(),
        frozenset(),
        frozenset({"-raw", "-verbose", "-vb", "-debug", "-db"}),
        frozenset(
            {
                "-count",
                "-offset",
                "-encoding",
                "-inputobject",
                "-erroraction",
                "-ea",
                "-warningaction",
                "-wa",
            }
        ),
    ),
    "less": (
        frozenset("cCeEfFgGiImMnNqQrRsSuUwWX"),
        frozenset("pPxjzbhoO"),
        frozenset({"--quiet", "--silent", "--raw-control-chars", "--quit-if-one-screen", "--no-init", "--help", "--version"}),
        frozenset({"--pattern", "--prompt", "--tabs"}),
    ),
    "more": (
        frozenset("dlfpscu"),
        frozenset(),
        frozenset({"--help", "--version"}),
        frozenset(),
    ),
}

# Separate closed option tables for grep/egrep/fgrep vs rg/ripgrep (arity differs e.g. -r, -E, -d)
_GNU_GREP_SHORT_BOOL = frozenset("EFGPivwxclLoqsHhnbrRaIZUzV")
_GNU_GREP_SHORT_VAL = frozenset("ABCmdD")
_GNU_GREP_LONG_BOOL = frozenset(
    {
        "--extended-regexp",
        "--fixed-strings",
        "--basic-regexp",
        "--perl-regexp",
        "--ignore-case",
        "--no-ignore-case",
        "--word-regexp",
        "--line-regexp",
        "--invert-match",
        "--count",
        "--files-without-match",
        "--files-with-matches",
        "--only-matching",
        "--quiet",
        "--silent",
        "--no-messages",
        "--with-filename",
        "--no-filename",
        "--line-number",
        "--byte-offset",
        "--initial-tab",
        "--null",
        "--recursive",
        "--dereference-recursive",
        "--text",
        "--null-data",
        "--line-buffered",
        "--mmap",
        "--color",
        "--colour",
        "--help",
        "--version",
    }
)
_GNU_GREP_LONG_VAL = frozenset(
    {
        "--max-count",
        "--after-context",
        "--before-context",
        "--context",
        "--label",
        "--color",
        "--colour",
        "--devices",
        "--directories",
        "--binary-files",
        "--exclude",
        "--exclude-dir",
        "--include",
    }
)
_GNU_GREP_FILE_VAL_LONG = frozenset({"--exclude-from", "--include-from"})
_COMMON_EXTRA_FILE_VAL_LONG = frozenset(
    {
        "--ignore-file",
        "--exclude-from",
        "--include-from",
        "--files-from",
        "--arg-file",
        "--glob-file",
        "--iglob-file",
        "--tag-file",
    }
)
_PATTERN_FILE_VAL_LONG = frozenset({"--file", "--regexp-file"})

_RG_SHORT_BOOL = frozenset("FPincclLvwxsSuUaHIoqz0.UpNhVb")
_RG_SHORT_VAL = frozenset("ABCmgtTjMErd")
_RG_LONG_BOOL = frozenset(
    {
        "--fixed-strings",
        "--pcre2",
        "--auto-hybrid-regex",
        "--ignore-case",
        "--case-sensitive",
        "--smart-case",
        "--word-regexp",
        "--line-regexp",
        "--invert-match",
        "--count",
        "--count-matches",
        "--files-without-match",
        "--files-with-matches",
        "--files",
        "--only-matching",
        "--quiet",
        "--no-messages",
        "--with-filename",
        "--no-filename",
        "--line-number",
        "--no-line-number",
        "--column",
        "--no-column",
        "--byte-offset",
        "--heading",
        "--no-heading",
        "--hidden",
        "--no-hidden",
        "--no-ignore",
        "--no-ignore-dot",
        "--no-ignore-exclude",
        "--no-ignore-files",
        "--no-ignore-global",
        "--no-ignore-parent",
        "--no-ignore-vcs",
        "--unrestricted",
        "--follow",
        "--no-follow",
        "--multiline",
        "--multiline-dotall",
        "--text",
        "--binary",
        "--search-zip",
        "--json",
        "--vimgrep",
        "--stats",
        "--pretty",
        "--null",
        "--null-data",
        "--passthru",
        "--trim",
        "--crlf",
        "--no-crlf",
        "--mmap",
        "--no-mmap",
        "--one-file-system",
        "--line-buffered",
        "--block-buffered",
        "--no-config",
        "--no-unicode",
        "--unicode",
        "--include-zero",
        "--stop-on-nonmatch",
        "--help",
        "--version",
        "--type-list",
    }
)
_RG_LONG_VAL = frozenset(
    {
        "--max-count",
        "--after-context",
        "--before-context",
        "--context",
        "--glob",
        "--iglob",
        "--type",
        "--type-not",
        "--type-add",
        "--type-clear",
        "--color",
        "--threads",
        "--encoding",
        "--engine",
        "--sort",
        "--sortr",
        "--replace",
        "--max-depth",
        "--max-columns",
        "--max-filesize",
        "--path-separator",
        "--colors",
        "--field-context-separator",
        "--field-match-separator",
        "--context-separator",
        "--hyperlink-format",
        "--dfa-size-limit",
        "--regex-size-limit",
    }
)
_RG_FILE_VAL_LONG = frozenset({"--ignore-file"})

_FINDSTR_BOOL_CHARS = frozenset("belrsixvmnp")
_FIND_BOOL_SWITCHES = frozenset({"/v", "/c", "/n", "/i", "/off", "/offline"})

_SLS_BOOL_FLAGS = frozenset(
    {
        "raw",
        "simplematch",
        "casesensitive",
        "quiet",
        "list",
        "notmatch",
        "allmatches",
        "noemphasis",
        "verbose",
        "vb",
        "debug",
        "db",
    }
)
_SLS_VAL_FLAGS = frozenset(
    {
        "encoding",
        "context",
        "include",
        "exclude",
        "culture",
        "erroraction",
        "ea",
        "warningaction",
        "wa",
        "outvariable",
        "ov",
        "errorvariable",
        "ev",
    }
)

_SED_SHORT_BOOL = frozenset("nEruzs")
_SED_LONG_BOOL = frozenset(
    {
        "--quiet",
        "--silent",
        "--regexp-extended",
        "--posix",
        "--unbuffered",
        "--null-data",
        "--separate",
        "--help",
        "--version",
    }
)
_AWK_SHORT_BOOL = frozenset("PcrStbgknOs")
_AWK_SHORT_VAL = frozenset("FvW")
_AWK_LONG_BOOL = frozenset({"--posix", "--traditional", "--re-interval", "--sandbox", "--help", "--version"})
_AWK_LONG_VAL = frozenset({"--assign", "--field-separator"})

_CERTUTIL_KNOWN_SWITCHES = frozenset(
    {
        "dump",
        "encode",
        "encodehex",
        "decode",
        "decodehex",
        "hashfile",
        "verify",
        "v",
        "f",
        "gmt",
        "seconds",
        "split",
        "silent",
        "config",
        "user",
        "enterprise",
        "store",
        "urlcache",
        "?",
        "help",
    }
)

_COPY_PS_BOOL_FLAGS = frozenset(
    {
        "container",
        "force",
        "fo",
        "recurse",
        "r",
        "passthru",
        "whatif",
        "wi",
        "confirm",
        "cf",
        "verbose",
        "vb",
        "debug",
        "db",
    }
)
_COPY_PS_VAL_FLAGS = frozenset(
    {
        "filter",
        "include",
        "exclude",
        "credential",
        "fromsession",
        "tosession",
        "erroraction",
        "ea",
        "warningaction",
        "wa",
        "outvariable",
        "ov",
        "errorvariable",
        "ev",
    }
)
_COPY_CMD_SWITCHES = frozenset({"/y", "/-y", "/v", "/n", "/a", "/b", "/d", "/l", "/z"})
_COPY_POSIX_SHORT_BOOL = frozenset("rRfinpavuLP")

_PIPE_ITEM_PRODUCERS = frozenset(
    {
        "get-item",
        "gi",
        "get-childitem",
        "gci",
        "ls",
        "dir",
        "resolve-path",
        "rvpa",
        "convert-path",
        "cvpa",
        "join-path",
        "get-itemproperty",
        "gp",
    }
)
_PIPE_PRODUCER_SKIP_VAL_FLAGS = frozenset(
    {
        "depth",
        "exclude",
        "attributes",
        "credential",
        "stream",
        "erroraction",
        "ea",
        "warningaction",
        "wa",
        "outvariable",
        "ov",
        "errorvariable",
        "ev",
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
_CMD_LOOP_VAR_RE = re.compile(r"%%?(?:~[A-Za-z0-9_$:]*)?[A-Za-z0-9*]")
_CMD_DELAYED_VAR_RE = re.compile(r"![A-Za-z_][A-Za-z0-9_]*!")


def _is_secret_target_resolved(tok: lexer.Token, shell: str, environ: dict[str, str]) -> bool:
    """Return True iff tok is a non-empty statically resolvable literal path (never $var/(...)/$(...)/FOR var)."""
    v = tok.value.strip()
    raw = tok.raw.strip()
    if not v:
        return False
    if shell == "ps":
        if tok.quote_char == "'":
            return True
        if not tok.quoted:
            if v.startswith(("(", "@(", "{")) or raw.startswith(("(", "@(", "{")):
                return False
            if v.startswith("@") and len(v) > 1 and (v[1].isalpha() or v[1] == "_"):
                return False
            if "::" in v and ("(" in v or v.startswith("[")):
                return False
        if "$(" in v or "$(" in raw:
            return False
        expanded = winpath.expand_vars(v, environ)
        if winpath.has_unexpanded_vars(expanded):
            return False
        if "$" in expanded and lexer._get_ps_var_ref_re().search(expanded):
            return False
        return True
    if shell == "cmd":
        if not tok.quoted and ("(" in v or ")" in v):
            return False
        expanded = winpath.expand_vars(v, environ)
        if winpath.has_unexpanded_vars(expanded):
            return False
        if "%" in expanded and _CMD_LOOP_VAR_RE.search(expanded):
            return False
        if "!" in expanded and _CMD_DELAYED_VAR_RE.search(expanded):
            return False
        return True
    # posix
    if tok.quote_char == "'":
        return True
    if "$(" in v or "`" in v:
        return False
    expanded = winpath.expand_vars(v, environ)
    if winpath.has_unexpanded_vars(expanded):
        return False
    if "$" in expanded and lexer._get_ps_var_ref_re().search(expanded):
        return False
    return True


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


def _expand_target_tokens(tok: lexer.Token, shell: str) -> list[lexer.Token]:
    if shell == "ps":
        return [t for t in lexer.expand_ps_target_tokens(tok) if t.value.strip()]
    return [tok] if tok.value.strip() else []


def _collect_ps_colon_or_list_targets(
    tok: lexer.Token,
    args: list[lexer.Token],
    idx: int,
    has_colon: bool,
) -> tuple[list[lexer.Token], int]:
    """Collect PowerShell -Path targets for either colon-bound or space-separated forms."""
    out: list[lexer.Token] = []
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


def _any_target_secret(
    targets: list[lexer.Token],
    base_cwd: str | None,
    environ: dict[str, str],
) -> bool:
    for t in targets:
        if is_secret_path(t.value, base_cwd, environ):
            return True
    return False


def _any_raw_secret(
    targets: list[str],
    base_cwd: str | None,
    environ: dict[str, str],
) -> bool:
    for t in targets:
        if is_secret_path(t, base_cwd, environ):
            return True
    return False


def _extract_direct_reader_targets(
    seg: lexer.CommandSegment,
    base_cwd: str | None,
    environ: dict[str, str],
) -> tuple[list[lexer.Token], bool]:
    cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
    short_bool, short_val, long_bool, long_val = _DIRECT_FLAGS_BY_CMD.get(
        cmd, (frozenset(), frozenset(), frozenset(), frozenset())
    )
    targets: list[lexer.Token] = []
    args_ok = True
    args = seg.tokens[1:]
    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not positional_only and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and not tok.quoted and seg.shell == "ps" and tok.raw.strip() == ",":
            i += 1
            continue
        if not positional_only and v.startswith("-") and len(v) > 1:
            name, sep, val = v[1:].partition(":")
            nl = name.lower()
            flag_key = "-" + nl
            if seg.shell == "ps" and cmd in ("cat", "gc", "get-content", "type", "format-hex", "fhx") and (
                nl in ("p", "pa", "pat", "path", "lp", "pspath")
                or (len(nl) >= 2 and ("path".startswith(nl) or "literalpath".startswith(nl)))
            ):
                more, next_i = _collect_ps_colon_or_list_targets(tok, args, i, bool(sep))
                if not more:
                    args_ok = False
                targets.extend(more)
                i = next_i
                continue
            if sep and seg.shell == "ps":
                if flag_key not in long_val and flag_key not in long_bool:
                    args_ok = False
                val_tok = lexer.split_ps_colon_value(tok)
                if val_tok is not None:
                    for sub in _expand_target_tokens(val_tok, "ps"):
                        if not _is_secret_target_resolved(sub, "ps", environ):
                            args_ok = False
                        elif nl in ("filter", "include", "inputobject") and is_secret_path(
                            sub.value, base_cwd, environ
                        ):
                            args_ok = False
                else:
                    args_ok = False
                i += 1
                continue
            if v.startswith("--"):
                if "=" in vl:
                    head, _, rhs = v.partition("=")
                    hl = head.lower()
                    raw_rhs = tok.raw.partition("=")[2] if "=" in tok.raw else rhs
                    rhs_tok = lexer.Token(
                        rhs, raw_rhs, tok.quoted, tok.quote_char if tok.quoted else ""
                    )
                    if hl in _COMMON_EXTRA_FILE_VAL_LONG or hl in _PATTERN_FILE_VAL_LONG:
                        if rhs:
                            targets.append(rhs_tok)
                        else:
                            args_ok = False
                        if not (cmd == "less" and hl == "--tag-file"):
                            args_ok = False
                        i += 1
                        continue
                    if hl not in long_val:
                        args_ok = False
                    elif rhs and not _is_secret_target_resolved(rhs_tok, seg.shell, environ):
                        args_ok = False
                    i += 1
                    continue
                if vl in _COMMON_EXTRA_FILE_VAL_LONG or vl in _PATTERN_FILE_VAL_LONG:
                    if not (cmd == "less" and vl == "--tag-file"):
                        args_ok = False
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                    i += 2
                    continue
                if vl in long_val:
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    for sub in _expand_target_tokens(args[i + 1], seg.shell):
                        if not _is_secret_target_resolved(sub, seg.shell, environ):
                            args_ok = False
                    i += 2
                    continue
                if vl in long_bool:
                    i += 1
                    continue
                args_ok = False
                i += 1
                continue
            # Single-dash long PS flag (e.g. -TotalCount, -Raw, -Encoding)
            if "=" not in v and vl in long_val:
                if i + 1 >= len(args):
                    args_ok = False
                    i += 1
                    continue
                val_tok = args[i + 1]
                for sub in _expand_target_tokens(val_tok, seg.shell):
                    if not _is_secret_target_resolved(sub, seg.shell, environ):
                        args_ok = False
                    elif vl in ("-filter", "-include", "-inputobject") and is_secret_path(
                        sub.value, base_cwd, environ
                    ):
                        args_ok = False
                i += 2
                continue
            if "=" not in v and vl in long_bool:
                i += 1
                continue
            # Single-dash short option cluster (e.g. -n, -n20, -vn 10, -c)
            if "=" not in v and (short_bool or short_val):
                cluster = v[1:]
                j = 0
                consumed_next = False
                while j < len(cluster):
                    ch = cluster[j]
                    if cmd == "less" and ch == "T":
                        if j + 1 < len(cluster):
                            tail = cluster[j + 1 :]
                            targets.append(lexer.Token(tail, tail, False, ""))
                            break
                        if i + 1 >= len(args):
                            args_ok = False
                        else:
                            targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                            consumed_next = True
                        break
                    if ch in short_val:
                        if j + 1 < len(cluster):
                            break
                        if i + 1 >= len(args):
                            args_ok = False
                        else:
                            for sub in _expand_target_tokens(args[i + 1], seg.shell):
                                if not _is_secret_target_resolved(sub, seg.shell, environ):
                                    args_ok = False
                            consumed_next = True
                        break
                    if ch in short_bool:
                        j += 1
                        continue
                    args_ok = False
                    break
                i += 2 if consumed_next else 1
                continue
            # Unknown single-dash flag
            args_ok = False
            i += 1
            continue
        if not positional_only and seg.shell == "cmd" and v.startswith("/") and "/" not in v[1:]:
            if cmd == "more" and (vl in ("/e", "/c", "/p", "/s") or vl.startswith("/t")):
                i += 1
                continue
            if not is_secret_path(v, base_cwd, environ):
                args_ok = False
                i += 1
                continue
        targets.extend(_expand_target_tokens(tok, seg.shell))
        i += 1
    return targets, args_ok


def _extract_grep_targets(
    seg: lexer.CommandSegment,
    base_cwd: str | None,
    environ: dict[str, str],
) -> tuple[list[lexer.Token], bool]:
    cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
    args = seg.tokens[1:]
    targets: list[lexer.Token] = []
    positionals: list[lexer.Token] = []
    has_explicit_pattern = False
    args_ok = True

    is_rg = cmd in ("rg", "ripgrep")
    short_bool = _RG_SHORT_BOOL if is_rg else _GNU_GREP_SHORT_BOOL
    short_val = _RG_SHORT_VAL if is_rg else _GNU_GREP_SHORT_VAL
    long_bool = _RG_LONG_BOOL if is_rg else _GNU_GREP_LONG_BOOL
    long_val = _RG_LONG_VAL if is_rg else _GNU_GREP_LONG_VAL
    known_file_val_long = _RG_FILE_VAL_LONG if is_rg else _GNU_GREP_FILE_VAL_LONG

    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not positional_only and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only:
            if cmd in ("findstr", "find") and v.startswith("/") and (
                "/" not in v[1:] or vl.startswith(("/c:", "/g:", "/f:", "/d:", "/a:"))
            ):
                if cmd == "find":
                    if vl not in _FIND_BOOL_SWITCHES:
                        args_ok = False
                    i += 1
                    continue
                if vl.startswith("/c:"):
                    has_explicit_pattern = True
                elif vl.startswith("/g:"):
                    has_explicit_pattern = True
                    targets.append(lexer.Token(v[3:], v[3:], False, ""))
                elif vl.startswith("/f:"):
                    targets.append(lexer.Token(v[3:], v[3:], False, ""))
                elif vl.startswith(("/d:", "/a:")):
                    pass
                elif vl == "/c":
                    has_explicit_pattern = True
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                        args_ok = False
                    i += 2
                    continue
                elif vl in ("/g", "/f"):
                    if vl == "/g":
                        has_explicit_pattern = True
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                    i += 2
                    continue
                elif vl in ("/d", "/a"):
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                        args_ok = False
                    i += 2
                    continue
                elif vl == "/offline" or (len(vl) > 1 and all(ch in _FINDSTR_BOOL_CHARS for ch in vl[1:])):
                    pass
                else:
                    args_ok = False
                i += 1
                continue

            if v.startswith("-") and len(v) > 1:
                if cmd in ("findstr", "find"):
                    args_ok = False
                    i += 1
                    continue
                if v.startswith("--"):
                    if vl == "--regexp":
                        has_explicit_pattern = True
                        if i + 1 >= len(args):
                            args_ok = False
                            i += 1
                            continue
                        if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                            args_ok = False
                        i += 2
                        continue
                    if vl.startswith("--regexp="):
                        has_explicit_pattern = True
                        rhs = v.split("=", 1)[1]
                        if rhs and not _is_secret_target_resolved(
                            lexer.Token(rhs, rhs, tok.quoted, tok.quote_char if tok.quoted else ""),
                            seg.shell,
                            environ,
                        ):
                            args_ok = False
                        i += 1
                        continue
                    if vl in _PATTERN_FILE_VAL_LONG:
                        has_explicit_pattern = True
                        if i + 1 >= len(args):
                            args_ok = False
                            i += 1
                            continue
                        targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                        i += 2
                        continue
                    if "=" in vl and vl.split("=", 1)[0] in _PATTERN_FILE_VAL_LONG:
                        has_explicit_pattern = True
                        rhs = v.split("=", 1)[1]
                        raw_rhs = tok.raw.partition("=")[2] if "=" in tok.raw else rhs
                        if rhs:
                            targets.append(
                                lexer.Token(
                                    rhs, raw_rhs, tok.quoted, tok.quote_char if tok.quoted else ""
                                )
                            )
                        else:
                            args_ok = False
                        i += 1
                        continue
                    if vl in known_file_val_long or vl in _COMMON_EXTRA_FILE_VAL_LONG:
                        if vl not in known_file_val_long:
                            args_ok = False
                        if i + 1 >= len(args):
                            args_ok = False
                            i += 1
                            continue
                        targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                        i += 2
                        continue
                    if "=" in vl:
                        head, _, rhs = v.partition("=")
                        hl = head.lower()
                        raw_rhs = tok.raw.partition("=")[2] if "=" in tok.raw else rhs
                        rhs_tok = lexer.Token(
                            rhs, raw_rhs, tok.quoted, tok.quote_char if tok.quoted else ""
                        )
                        if hl in known_file_val_long or hl in _COMMON_EXTRA_FILE_VAL_LONG:
                            if hl not in known_file_val_long:
                                args_ok = False
                            if rhs:
                                targets.append(rhs_tok)
                            else:
                                args_ok = False
                            i += 1
                            continue
                        if hl not in long_val:
                            args_ok = False
                        else:
                            if rhs and not _is_secret_target_resolved(
                                rhs_tok, seg.shell, environ
                            ):
                                args_ok = False
                            if hl in ("--glob", "--iglob", "--include") and is_secret_path(
                                rhs, base_cwd, environ
                            ):
                                args_ok = False
                        i += 1
                        continue
                    if vl in long_val and vl not in long_bool:
                        if i + 1 >= len(args):
                            args_ok = False
                            i += 1
                            continue
                        for sub in _expand_target_tokens(args[i + 1], seg.shell):
                            if not _is_secret_target_resolved(sub, seg.shell, environ):
                                args_ok = False
                            elif vl in ("--glob", "--iglob", "--include") and is_secret_path(
                                sub.value, base_cwd, environ
                            ):
                                args_ok = False
                        i += 2
                        continue
                    if vl in long_bool:
                        i += 1
                        continue
                    args_ok = False
                    i += 1
                    continue

                # Single-dash short option cluster: scan character-by-character!
                # Handles -nefoo, -iefoo, -nf.env, -rn, -F, -A2, -A 2, and rejects unknown chars.
                cluster = v[1:]
                j = 0
                consumed_next = False
                while j < len(cluster):
                    ch = cluster[j]
                    if ch == "e":
                        has_explicit_pattern = True
                        if j + 1 < len(cluster):
                            # Attached pattern suffix (e.g. -nefoo, -iefoo)
                            tail = cluster[j + 1 :]
                            if not _is_secret_target_resolved(
                                lexer.Token(tail, tail, False, ""), seg.shell, environ
                            ):
                                args_ok = False
                            break
                        if i + 1 >= len(args):
                            args_ok = False
                        else:
                            if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                                args_ok = False
                            consumed_next = True
                        break
                    if ch == "f":
                        has_explicit_pattern = True
                        if j + 1 < len(cluster):
                            tail = cluster[j + 1 :]
                            targets.append(lexer.Token(tail, tail, False, ""))
                            break
                        if i + 1 >= len(args):
                            args_ok = False
                        else:
                            targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                            consumed_next = True
                        break
                    if ch in short_val:
                        if j + 1 < len(cluster):
                            tail = cluster[j + 1 :]
                            if ch == "T" and is_secret_path(tail, base_cwd, environ):
                                targets.append(lexer.Token(tail, tail, False, ""))
                            if not _is_secret_target_resolved(
                                lexer.Token(tail, tail, False, ""), seg.shell, environ
                            ):
                                args_ok = False
                            elif ch == "g" and is_secret_path(tail, base_cwd, environ):
                                args_ok = False
                            break
                        if i + 1 >= len(args):
                            args_ok = False
                        else:
                            for sub in _expand_target_tokens(args[i + 1], seg.shell):
                                if ch == "T" and is_secret_path(sub.value, base_cwd, environ):
                                    targets.append(sub)
                                if not _is_secret_target_resolved(sub, seg.shell, environ):
                                    args_ok = False
                                elif ch == "g" and is_secret_path(sub.value, base_cwd, environ):
                                    args_ok = False
                            consumed_next = True
                        break
                    if ch in short_bool:
                        j += 1
                        continue
                    # Unknown short option -> never sign verified_secret_safe=True
                    args_ok = False
                    break
                i += 2 if consumed_next else 1
                continue

        positionals.extend(_expand_target_tokens(tok, seg.shell))
        i += 1

    if has_explicit_pattern:
        targets.extend(positionals)
    elif len(positionals) >= 2:
        targets.extend(positionals[1:])
    return targets, args_ok


def _extract_sls_targets(
    seg: lexer.CommandSegment,
    base_cwd: str | None,
    environ: dict[str, str],
) -> tuple[list[lexer.Token], bool]:
    args = seg.tokens[1:]
    targets: list[lexer.Token] = []
    positionals: list[lexer.Token] = []
    has_pattern = False
    args_ok = True

    i = 0
    while i < len(args):
        tok = args[i]
        v = tok.value
        if not tok.quoted and tok.raw.strip() == ",":
            i += 1
            continue
        if v.startswith("-") and len(v) > 1:
            name, sep, val = v[1:].partition(":")
            nl = name.lower()
            if len(nl) >= 4 and "pattern".startswith(nl):
                has_pattern = True
                if sep:
                    val_tok = lexer.split_ps_colon_value(tok)
                    if val_tok is None or not _is_secret_target_resolved(val_tok, "ps", environ):
                        args_ok = False
                    i += 1
                else:
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                    else:
                        if not _is_secret_target_resolved(args[i + 1], "ps", environ):
                            args_ok = False
                        i += 2
                continue
            if nl in ("p", "pa", "path", "lp", "pspath") or (
                len(nl) >= 2 and ("path".startswith(nl) or "literalpath".startswith(nl))
            ):
                more, next_i = _collect_ps_colon_or_list_targets(tok, args, i, bool(sep))
                if not more:
                    args_ok = False
                targets.extend(more)
                i = next_i
                continue
            if sep:
                if nl not in _SLS_VAL_FLAGS and nl not in _SLS_BOOL_FLAGS:
                    args_ok = False
                val_tok = lexer.split_ps_colon_value(tok)
                if val_tok is not None:
                    for sub in _expand_target_tokens(val_tok, "ps"):
                        if not _is_secret_target_resolved(sub, "ps", environ):
                            args_ok = False
                        elif nl == "include" and is_secret_path(sub.value, base_cwd, environ):
                            args_ok = False
                else:
                    args_ok = False
                i += 1
                continue
            if nl in _SLS_VAL_FLAGS:
                if i + 1 >= len(args):
                    args_ok = False
                    i += 1
                    continue
                for sub in _expand_target_tokens(args[i + 1], "ps"):
                    if not _is_secret_target_resolved(sub, "ps", environ):
                        args_ok = False
                    elif nl == "include" and is_secret_path(sub.value, base_cwd, environ):
                        args_ok = False
                i += 2
                continue
            if nl in _SLS_BOOL_FLAGS:
                i += 1
                continue
            args_ok = False
            i += 1
            continue

        positionals.extend(_expand_target_tokens(tok, "ps"))
        i += 1

    if has_pattern:
        targets.extend(positionals)
    elif len(positionals) >= 2:
        targets.extend(positionals[1:])
    return targets, args_ok


def _extract_sed_awk_targets(
    seg: lexer.CommandSegment,
    is_sed: bool,
    environ: dict[str, str],
) -> tuple[list[lexer.Token], bool]:
    args = seg.tokens[1:]
    targets: list[lexer.Token] = []
    positionals: list[lexer.Token] = []
    has_explicit_prog = False
    args_ok = True

    short_bool = _SED_SHORT_BOOL if is_sed else _AWK_SHORT_BOOL
    short_val = frozenset() if is_sed else _AWK_SHORT_VAL
    long_bool = _SED_LONG_BOOL if is_sed else _AWK_LONG_BOOL
    long_val = frozenset() if is_sed else _AWK_LONG_VAL

    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not positional_only and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and v.startswith("-") and len(v) > 1:
            if v.startswith("--"):
                if (is_sed and vl == "--expression") or (not is_sed and vl == "--source"):
                    has_explicit_prog = True
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                        args_ok = False
                    i += 2
                    continue
                if (is_sed and vl.startswith("--expression=")) or (
                    not is_sed and vl.startswith("--source=")
                ):
                    has_explicit_prog = True
                    i += 1
                    continue
                if vl == "--file":
                    has_explicit_prog = True
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                    i += 2
                    continue
                if vl.startswith("--file="):
                    has_explicit_prog = True
                    rhs = v.split("=", 1)[1]
                    raw_rhs = tok.raw.partition("=")[2] if "=" in tok.raw else rhs
                    if rhs:
                        targets.append(lexer.Token(rhs, raw_rhs, False, ""))
                    else:
                        args_ok = False
                    i += 1
                    continue
                if vl in _COMMON_EXTRA_FILE_VAL_LONG:
                    args_ok = False
                    if i + 1 >= len(args):
                        i += 1
                        continue
                    targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                    i += 2
                    continue
                if "=" in vl:
                    head, _, rhs = v.partition("=")
                    hl = head.lower()
                    if hl in _COMMON_EXTRA_FILE_VAL_LONG:
                        args_ok = False
                        if rhs:
                            raw_rhs = tok.raw.partition("=")[2] if "=" in tok.raw else rhs
                            targets.append(lexer.Token(rhs, raw_rhs, False, ""))
                        i += 1
                        continue
                    if hl not in long_val:
                        args_ok = False
                    i += 1
                    continue
                if vl in long_val:
                    if i + 1 >= len(args):
                        args_ok = False
                        i += 1
                        continue
                    if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                        args_ok = False
                    i += 2
                    continue
                if vl in long_bool:
                    i += 1
                    continue
                args_ok = False
                i += 1
                continue

            # Single-dash short cluster scan
            cluster = v[1:]
            j = 0
            consumed_next = False
            while j < len(cluster):
                ch = cluster[j]
                if ch == "e":
                    has_explicit_prog = True
                    if j + 1 < len(cluster):
                        break
                    if i + 1 >= len(args):
                        args_ok = False
                    else:
                        if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                            args_ok = False
                        consumed_next = True
                    break
                if ch == "f":
                    has_explicit_prog = True
                    if j + 1 < len(cluster):
                        tail = cluster[j + 1 :]
                        targets.append(lexer.Token(tail, tail, False, ""))
                        break
                    if i + 1 >= len(args):
                        args_ok = False
                    else:
                        targets.extend(_expand_target_tokens(args[i + 1], seg.shell))
                        consumed_next = True
                    break
                if ch in short_val:
                    if j + 1 < len(cluster):
                        break
                    if i + 1 >= len(args):
                        args_ok = False
                    else:
                        if not _is_secret_target_resolved(args[i + 1], seg.shell, environ):
                            args_ok = False
                        consumed_next = True
                    break
                if ch in short_bool:
                    j += 1
                    continue
                args_ok = False
                break
            i += 2 if consumed_next else 1
            continue
        positionals.extend(_expand_target_tokens(tok, seg.shell))
        i += 1

    if has_explicit_prog:
        targets.extend(positionals)
    elif len(positionals) >= 2:
        targets.extend(positionals[1:])
    return targets, args_ok


def _extract_certutil_targets(
    seg: lexer.CommandSegment,
    environ: dict[str, str],
) -> tuple[list[lexer.Token], bool]:
    args = seg.tokens[1:]
    is_read_mode = False
    targets: list[lexer.Token] = []
    args_ok = True
    for tok in args:
        v = tok.value
        vl = v.lower()
        if vl.startswith("-") or (vl.startswith("/") and "/" not in vl[1:]):
            sw = vl[1:]
            if sw in ("dump", "encode", "encodehex"):
                is_read_mode = True
            elif sw not in _CERTUTIL_KNOWN_SWITCHES:
                args_ok = False
            continue
        expanded = _expand_target_tokens(tok, seg.shell)
        if not is_read_mode:
            for sub in expanded:
                if not _is_secret_target_resolved(sub, seg.shell, environ):
                    args_ok = False
        targets.extend(expanded)
    return (targets if is_read_mode else []), args_ok


def _extract_copy_to_con_targets(
    seg: lexer.CommandSegment,
    environ: dict[str, str],
) -> tuple[list[lexer.Token], bool]:
    args = seg.tokens[1:]
    sources: list[lexer.Token] = []
    dest_tok: lexer.Token | None = None
    positionals: list[lexer.Token] = []
    args_ok = True

    i = 0
    while i < len(args):
        tok = args[i]
        v = tok.value
        vl = v.lower()
        if not tok.quoted and seg.shell == "ps" and tok.raw.strip() == ",":
            i += 1
            continue
        if seg.shell == "ps" and v.startswith("-") and len(v) > 1:
            name, sep, val = v[1:].partition(":")
            nl = name.lower()
            if nl in ("p", "pa", "pat", "path", "lp", "pspath") or (
                len(nl) >= 2 and ("path".startswith(nl) or "literalpath".startswith(nl))
            ):
                more, next_i = _collect_ps_colon_or_list_targets(tok, args, i, bool(sep))
                if not more:
                    args_ok = False
                sources.extend(more)
                i = next_i
                continue
            if len(nl) >= 2 and "destination".startswith(nl):
                if sep:
                    dest_tok = lexer.split_ps_colon_value(tok)
                    i += 1
                elif i + 1 < len(args):
                    dest_tok = args[i + 1]
                    i += 2
                else:
                    args_ok = False
                    i += 1
                continue
            if sep:
                if nl not in _COPY_PS_VAL_FLAGS and nl not in _COPY_PS_BOOL_FLAGS:
                    args_ok = False
                i += 1
                continue
            if nl in _COPY_PS_VAL_FLAGS:
                if i + 1 >= len(args):
                    args_ok = False
                    i += 1
                else:
                    i += 2
                continue
            if nl in _COPY_PS_BOOL_FLAGS:
                i += 1
                continue
            args_ok = False
            i += 1
            continue
        if seg.shell == "cmd" and v.startswith("/") and "/" not in v[1:]:
            if vl not in _COPY_CMD_SWITCHES:
                args_ok = False
            i += 1
            continue
        if seg.shell == "posix" and v.startswith("-") and len(v) > 1:
            if not v.startswith("--") and all(ch in _COPY_POSIX_SHORT_BOOL for ch in v[1:]):
                i += 1
                continue
            args_ok = False
            i += 1
            continue
        positionals.extend(_expand_target_tokens(tok, seg.shell))
        i += 1

    if dest_tok is None and len(positionals) >= 2:
        dest_tok = positionals[-1]
        sources.extend(positionals[:-1])
    elif dest_tok is not None:
        sources.extend(positionals)

    if dest_tok is not None:
        dest_expanded = _expand_target_tokens(dest_tok, seg.shell)
        if not dest_expanded or any(
            not _is_secret_target_resolved(dt, seg.shell, environ) for dt in dest_expanded
        ):
            return [], False
        if any(_CON_DEVICE_RE.match(dt.value.strip()) for dt in dest_expanded):
            return sources, args_ok
    return [], args_ok


def _extract_pipe_producer_targets(
    raw_upstream: str,
    shell: str,
) -> list[lexer.Token]:
    """Extract path/filter/include targets from an upstream file-item producer in a pipeline.

    Handles Get-Item / gi / Get-ChildItem / gci / ls / dir / Resolve-Path / Join-Path piped into
    Get-Content / gc / cat / type / Select-String / etc.
    """
    s = raw_upstream.strip()
    if not s:
        return []
    if shell == "ps":
        eff = lexer._strip_ps_assignment_prefix(
            lexer._strip_ps_return_prefix(lexer._strip_ps_outer_parens(s))
        )
        toks, _ = lexer.tokenize_ps(eff)
        while toks and not toks[0].quoted and toks[0].value in ("&", "."):
            toks = toks[1:]
    elif shell == "cmd":
        rem, cnt, _ = lexer.strip_leading_cmd_call(s, "cmd")
        toks, _ = lexer.tokenize_cmd(rem if cnt > 0 and rem else s)
    else:
        toks, _ = lexer.tokenize_posix(s)
    if not toks:
        return []
    cname = lexer.normalize_cmd_name(toks[0].value)
    if cname not in _PIPE_ITEM_PRODUCERS:
        return []

    args = toks[1:]
    out: list[lexer.Token] = []
    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        v = tok.value
        if not positional_only and v == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and not tok.quoted and shell == "ps" and tok.raw.strip() == ",":
            i += 1
            continue
        if not positional_only and v.startswith("-") and len(v) > 1:
            name, sep, _ = v[1:].partition(":")
            nl = name.lower()
            if shell == "ps" and (
                nl in ("p", "pa", "pat", "path", "lp", "pspath", "filter", "include", "childpath", "additionalchildpath")
                or (len(nl) >= 2 and ("path".startswith(nl) or "literalpath".startswith(nl)))
            ):
                more, next_i = _collect_ps_colon_or_list_targets(tok, args, i, bool(sep))
                out.extend(more)
                i = next_i
                continue
            if not sep and shell == "ps" and nl in _PIPE_PRODUCER_SKIP_VAL_FLAGS:
                i += 2
                continue
            i += 1
            continue
        if not positional_only and shell == "cmd" and v.startswith("/") and "/" not in v[1:]:
            i += 1
            continue
        out.extend(_expand_target_tokens(tok, shell))
        i += 1
    return out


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
        if seg.redirs_in and _any_raw_secret(seg.redirs_in, eff_base, environ):
            return _SECRET_HIT

        if not seg.tokens:
            continue
        cmd = lexer.normalize_cmd_name(seg.tokens[0].value)

        is_reader = False
        targets: list[lexer.Token] = []
        args_ok = True
        if cmd in _DIRECT_READERS:
            is_reader = True
            targets, args_ok = _extract_direct_reader_targets(seg, eff_base, environ)
        elif cmd in _GREP_LIKE:
            is_reader = True
            targets, args_ok = _extract_grep_targets(seg, eff_base, environ)
        elif cmd in _SLS_LIKE:
            is_reader = True
            targets, args_ok = _extract_sls_targets(seg, eff_base, environ)
        elif cmd in _SED_LIKE:
            is_reader = True
            targets, args_ok = _extract_sed_awk_targets(seg, is_sed=True, environ=environ)
        elif cmd in _AWK_LIKE:
            is_reader = True
            targets, args_ok = _extract_sed_awk_targets(seg, is_sed=False, environ=environ)
        elif cmd == "certutil":
            is_reader = True
            targets, args_ok = _extract_certutil_targets(seg, environ)
        elif cmd in _COPY_READERS:
            is_reader = True
            targets, args_ok = _extract_copy_to_con_targets(seg, environ)

        if targets and _any_target_secret(targets, eff_base, environ):
            return _SECRET_HIT

        # Piped file-item producer -> reader (e.g. Get-Item .env | Get-Content, gci .env | gc)
        if is_reader and seg.has_pipe_in:
            upstream_list = seg.pipe_prev_raws if seg.pipe_prev_raws else ([seg.prev_raw] if seg.prev_raw else [])
            for up_raw in upstream_list:
                up_targets = _extract_pipe_producer_targets(up_raw, seg.shell)
                if up_targets and _any_target_secret(up_targets, eff_base, environ):
                    return _SECRET_HIT

        # Positive-proof closed whitelist: require known non-script-language reader, all known
        # options, no splat, no piped input, non-empty target list, and all targets/redirs
        # statically resolved. Script-language readers (sed/awk/gawk/mawk/nawk) NEVER sign
        # verified_secret_safe=True because their scripts can read arbitrary files (e.g. r/getline).
        if (
            is_reader
            and cmd not in _SED_LIKE
            and cmd not in _AWK_LIKE
            and args_ok
            and not seg.has_splat
            and not seg.has_pipe_in
            and bool(targets)
        ):
            redirs_ok = all(
                _is_secret_target_resolved(lexer.Token(r, r, False, ""), seg.shell, environ)
                for r in seg.redirs_in
            )
            targets_ok = all(
                _is_secret_target_resolved(t, seg.shell, environ) for t in targets
            )
            if redirs_ok and targets_ok:
                seg.verified_secret_safe = True

    # PowerShell expression readers: [IO.File]::ReadAll* and ${path}
    for raw_text, shell, cwd_override in plan.raw_texts:
        if shell == "ps":
            eff_base = _resolve_effective_base(cwd_override, unit_base, environ)
            if _check_ps_expression_readers(raw_text, eff_base, environ):
                return _SECRET_HIT

    return None
