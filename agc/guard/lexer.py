"""Custom PowerShell / cmd / POSIX lexers, wrapper expansion, and encoded-command decoding.

Hot-path safe: only imports base64, json, ntpath, re, and agc.common.winpath (no shlex).
"""

from __future__ import annotations

import re

from agc.common import winpath

MAX_NEST_DEPTH = 4
MAX_CLI_COMMANDS = 64
MAX_CLI_CMD_BYTES = 32 * 1024
MAX_FOR_STATIC_ITEMS = MAX_CLI_COMMANDS
_MAX_CHAINED_CALLS = 8

PS_SINGLE_QUOTES = frozenset({"'", "\u2018", "\u2019", "\u201a", "\u201b"})
PS_DOUBLE_QUOTES = frozenset({'"', "\u201c", "\u201d", "\u201e", "\u201f"})
PS_QUOTE_CHARS = PS_SINGLE_QUOTES | PS_DOUBLE_QUOTES
PS_DASH_CHARS = frozenset({"-", "\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212"})
PS_VAR_SCOPE_PREFIXES = ("local:", "script:", "global:", "private:", "using:", "variable:")
_PS_LINE_BREAKS = frozenset({"\n", "\r", "\u0085", "\u2028", "\u2029"})


def normalize_ps_var_name(name: str, *, strip_env: bool = False) -> str:
    """Normalize a PowerShell variable name by stripping leading scope qualifiers.

    Normalizes $local:p, $script:p, $global:p, $private:p, $using:p, $variable:p (and
    optionally $env:p when strip_env=True) to the canonical lowercase variable name so
    assignments and references match uniformly across scopes.
    """
    s = name.strip()
    if s.startswith("$"):
        s = s[1:]
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1].strip()
    low = s.lower()
    for pref in PS_VAR_SCOPE_PREFIXES:
        if low.startswith(pref) and len(low) > len(pref):
            return low[len(pref) :]
    if strip_env and low.startswith("env:") and len(low) > 4:
        return low[4:]
    return low


def is_ps_hspace(ch: str) -> bool:
    """Return True for PowerShell horizontal whitespace (space, tab, NBSP, Unicode Zs)."""
    return ch.isspace() and ch not in _PS_LINE_BREAKS


def normalize_ps_param_dashes(val: str) -> str:
    """Normalize leading Unicode dashes on unquoted PowerShell parameter tokens to ASCII '-'."""
    if not val or val[0] not in PS_DASH_CHARS:
        return val
    if val[0] == "-" and (len(val) < 2 or val[1] == "-" or val[1] not in PS_DASH_CHARS):
        return val
    head = val.partition(":")[0]
    if "\\" in head or "/" in head:
        return val
    if len(val) >= 2 and val[1] in PS_DASH_CHARS:
        return "--" + val[2:]
    return "-" + val[1:]

_PS_CD_CMDS = frozenset(
    {"cd", "chdir", "sl", "set-location", "pushd", "push-location", "popd", "pop-location"}
)
_CMD_CD_CMDS = frozenset({"cd", "chdir", "pushd", "popd"})
_POSIX_CD_CMDS = frozenset({"cd", "pushd", "popd"})

# Cold-path compiled regex caches (compiled lazily to keep hook cold start minimal)
_CMD_DRIVE_SWITCH_RE: re.Pattern[str] | None = None
_ABS_DRIVE_RE: re.Pattern[str] | None = None
_PS_ASSIGN_PREFIX_RE: re.Pattern[str] | None = None
_PS_PURE_VAR_RE: re.Pattern[str] | None = None
_HIGH_RISK_DELETE_RE: re.Pattern[str] | None = None
_HIGH_RISK_OTHER_RE: re.Pattern[str] | None = None
_PY_DELETE_CALL_RE: re.Pattern[str] | None = None
_PY_PATHLIB_DEL_RE: re.Pattern[str] | None = None
_NODE_DELETE_CALL_RE: re.Pattern[str] | None = None
_B64_CHARS_RE: re.Pattern[str] | None = None
_CMD_MULTI_SWITCH_RE: re.Pattern[str] | None = None
_PS_VAR_REF_RE: re.Pattern[str] | None = None
_CMD_FOR_VAR_ANY_RE: re.Pattern[str] | None = None
_CMD_DELAYED_VAR_RE: re.Pattern[str] | None = None
_CMD_ENV_SPAN_RE: re.Pattern[str] | None = None


def _get_ps_var_ref_re() -> re.Pattern[str]:
    global _PS_VAR_REF_RE
    if _PS_VAR_REF_RE is None:
        _PS_VAR_REF_RE = re.compile(r"\$(?:\{[^}]+\}|[A-Za-z_][A-Za-z0-9_:]*|[?^$_@*0-9])")
    return _PS_VAR_REF_RE


def _get_cmd_for_var_any_re() -> re.Pattern[str]:
    global _CMD_FOR_VAR_ANY_RE
    if _CMD_FOR_VAR_ANY_RE is None:
        _CMD_FOR_VAR_ANY_RE = re.compile(r"%%?(?:~[A-Za-z0-9_$:]*)?[A-Za-z0-9*]")
    return _CMD_FOR_VAR_ANY_RE


def _get_cmd_delayed_var_re() -> re.Pattern[str]:
    global _CMD_DELAYED_VAR_RE
    if _CMD_DELAYED_VAR_RE is None:
        _CMD_DELAYED_VAR_RE = re.compile(r"![A-Za-z_][A-Za-z0-9_]*!")
    return _CMD_DELAYED_VAR_RE


def _get_cmd_env_span_re() -> re.Pattern[str]:
    global _CMD_ENV_SPAN_RE
    if _CMD_ENV_SPAN_RE is None:
        _CMD_ENV_SPAN_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_()-]+%")
    return _CMD_ENV_SPAN_RE


def is_dynamic_token(tok: Token, shell: str = "ps") -> bool:
    """Return True if tok contains dynamic shell syntax that is NEVER statically safe.

    Rejects PS double-quoted strings / expandable here-strings containing '$' or backtick '`',
    $var / ${var}, (...) / $(...) / @(...) / {...}, splatting (@p), .NET static calls,
    cmd %VAR% / !VAR! / FOR vars (%i / %~i / %~fi / %~$PATH:i), and POSIX backticks / $var.
    Single-quoted literals ('...' / @'...'@) in PS/POSIX are static and return False.
    """
    v = tok.value.strip()
    raw = tok.raw.strip()
    if not v:
        return False
    if shell == "ps":
        if tok.quote_char == "'":
            return False
        if tok.quote_char == '"':
            if "$" in v or "$" in raw or "`" in v or "`" in raw:
                return True
        if "$(" in v or "$(" in raw:
            return True
        if not tok.quoted:
            if v.startswith(("(", "@(", "{")) or raw.startswith(("(", "@(", "{")):
                return True
            if v.startswith("@") and len(v) > 1 and (v[1].isalpha() or v[1] == "_"):
                return True
            if "::" in v and ("(" in v or v.startswith("[")):
                return True
        if "$" in v and _get_ps_var_ref_re().search(v):
            return True
        if "$" in raw and _get_ps_var_ref_re().search(raw):
            return True
        return False
    if shell == "cmd":
        if not tok.quoted and ("(" in v or ")" in v):
            return True
        if "%" in v:
            if winpath.has_unexpanded_vars(v):
                return True
            if _get_cmd_for_var_any_re().search(v):
                return True
        if "!" in v and _get_cmd_delayed_var_re().search(v):
            return True
        return False
    # posix
    if tok.quote_char == "'":
        return False
    if tok.quote_char == '"' and ("$" in v or "$" in raw or "`" in v or "`" in raw):
        return True
    if "$(" in v or "`" in v:
        return True
    if "$" in v and _get_ps_var_ref_re().search(v):
        return True
    return False

_CMD_KNOWN_PREFIX_SWITCHES = frozenset(
    {
        "/a",
        "/u",
        "/q",
        "/d",
        "/s",
        "/x",
        "/y",
        "/e:on",
        "/e:off",
        "/f:on",
        "/f:off",
        "/v:on",
        "/v:off",
    }
)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_known_cmd_prefix_switch(val: str) -> bool:
    tl = val.lower()
    if tl in _CMD_KNOWN_PREFIX_SWITCHES:
        return True
    if tl.startswith("/t:") and 1 <= len(tl) - 3 <= 2 and all(ch in _HEX_CHARS for ch in tl[3:]):
        return True
    return False


_PWSH_VAL_FLAGS = frozenset(
    {
        "ep",
        "ex",
        "exe",
        "exec",
        "executionpolicy",
        "windowstyle",
        "w",
        "inputformat",
        "if",
        "outputformat",
        "of",
        "configurationname",
        "configurationfile",
        "settingsfile",
        "psconsolefile",
        "version",
        "v",
        "custompipename",
    }
)
_PWSH_BOOL_FLAGS = frozenset(
    {
        "nop",
        "noprofile",
        "nol",
        "nologo",
        "noni",
        "noninteractive",
        "nointeractive",
        "noe",
        "noexit",
        "sta",
        "mta",
        "l",
        "login",
        "s",
        "sshs",
        "i",
        "interactive",
        "h",
        "help",
        "?",
        "importsystemmodules",
    }
)


def _is_known_pwsh_bool_flag(flag_name: str) -> bool:
    if flag_name in _PWSH_BOOL_FLAGS:
        return True
    if len(flag_name) >= 3:
        for full in ("noprofile", "nologo", "noninteractive", "noexit", "login", "interactive"):
            if full.startswith(flag_name):
                return True
    return False


def _is_known_pwsh_val_flag(flag_name: str) -> bool:
    if flag_name in _PWSH_VAL_FLAGS:
        return True
    if len(flag_name) >= 2 and "executionpolicy".startswith(flag_name) and flag_name.startswith("ex"):
        return True
    if len(flag_name) >= 2 and "windowstyle".startswith(flag_name) and flag_name.startswith("wi"):
        return True
    return False


_POSIX_SHELL_SHORT_FLAGS = frozenset("abcefhiklmnprstuvxBCEHPT")
_POSIX_SHELL_LONG_BOOL_FLAGS = frozenset(
    {
        "--login",
        "--noprofile",
        "--norc",
        "--posix",
        "--restricted",
        "--verbose",
        "--noediting",
        "--debugger",
        "--dump-strings",
        "--dump-po-strings",
        "--help",
        "--version",
    }
)
_POSIX_SHELL_LONG_VAL_FLAGS = frozenset({"--rcfile", "--init-file"})
_WSL_BOOL_FLAGS = frozenset({"--system", "--no-launch", "--debug-shell"})
_WSL_VAL_FLAGS = frozenset({"-d", "--distribution", "-u", "--user", "--shell-type"})
_IEX_COMMON_BOOL_FLAGS = frozenset({"-verbose", "-vb", "-debug", "-db", "-whatif", "-wi", "-confirm", "-cf"})
_IEX_COMMON_VAL_FLAGS = frozenset(
    {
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
        "-outbuffer",
        "-ob",
    }
)
_AGY_FAST_CLI_BOOL_FLAGS = frozenset(
    {
        "--compact",
        "--full",
        "--best-effort",
        "--dry-run",
        "--diff",
        "--verbose",
        "--quiet",
        "--no-color",
    }
)

_PS_START_PROCESS_FLAGS = frozenset(
    {
        "-filepath",
        "-fp",
        "-argumentlist",
        "-args",
        "-arg",
        "-workingdirectory",
        "-wd",
        "-verb",
        "-windowstyle",
        "-credential",
        "-wait",
        "-nonewwindow",
        "-passthru",
        "-loaduserprofile",
        "-usenewenvironment",
        "-redirectstandarderror",
        "-redirectstandardinput",
        "-redirectstandardoutput",
        "-whatif",
        "-confirm",
    }
)


def _get_ps_assign_re() -> re.Pattern[str]:
    global _PS_ASSIGN_PREFIX_RE
    if _PS_ASSIGN_PREFIX_RE is None:
        assign_var = (
            r"(?:\[\s*[A-Za-z0-9_.\[\],`]+\s*\]\s*)*"
            r"\$(?:[A-Za-z0-9_:]+|\{[^}]+\})"
            r"(?:\.[A-Za-z0-9_]+|\[[^\]]*\])*"
        )
        _PS_ASSIGN_PREFIX_RE = re.compile(
            rf"^{assign_var}(?:\s*,\s*{assign_var})*\s*(?:\+|-|\*|/|%)?=(?!=)\s*"
        )
    return _PS_ASSIGN_PREFIX_RE


def _get_ps_pure_var_re() -> re.Pattern[str]:
    global _PS_PURE_VAR_RE
    if _PS_PURE_VAR_RE is None:
        _PS_PURE_VAR_RE = re.compile(r"^\$(?:[A-Za-z0-9_:]+|\{[^}]+\})$")
    return _PS_PURE_VAR_RE


def _is_abs_drive(p: str) -> bool:
    return len(p) >= 3 and p[0].isalpha() and p[1] == ":" and p[2] in ("\\", "/")


def _is_cmd_drive_switch(v: str) -> bool:
    return len(v) == 2 and v[0].isalpha() and v[1] == ":"


class Token:
    __slots__ = ("value", "raw", "quoted", "quote_char")

    def __init__(
        self,
        value: str,
        raw: str,
        quoted: bool = False,
        quote_char: str = "",
    ) -> None:
        self.value = value
        self.raw = raw
        self.quoted = quoted
        self.quote_char = quote_char


class CommandSegment:
    __slots__ = (
        "shell",
        "tokens",
        "raw",
        "has_pipe_in",
        "after_cd",
        "has_splat",
        "redirs_in",
        "cwd_override",
        "prev_raw",
        "pipe_prev_raws",
        "assigned_vars",
        "expanded_wrapper",
        "verified_inline_delete",
        "verified_secret_safe",
        "verified_delete_safe",
        "verified_git_safe",
        "verified_sql_safe",
    )

    def __init__(
        self,
        shell: str,
        tokens: list[Token],
        raw: str,
        has_pipe_in: bool = False,
        after_cd: bool = False,
        has_splat: bool = False,
        redirs_in: list[str] | None = None,
        cwd_override: str | None = None,
        prev_raw: str = "",
        pipe_prev_raws: list[str] | None = None,
        assigned_vars: list[tuple[str, str]] | None = None,
        expanded_wrapper: bool = False,
        verified_inline_delete: bool = False,
        verified_secret_safe: bool = False,
        verified_delete_safe: bool = False,
        verified_git_safe: bool = False,
        verified_sql_safe: bool = False,
    ) -> None:
        self.shell = shell
        self.tokens = tokens
        self.raw = raw
        self.has_pipe_in = has_pipe_in
        self.after_cd = after_cd
        self.has_splat = has_splat
        self.redirs_in = redirs_in if redirs_in is not None else []
        self.cwd_override = cwd_override
        self.prev_raw = prev_raw
        self.pipe_prev_raws = pipe_prev_raws if pipe_prev_raws is not None else ([] if not prev_raw else [prev_raw])
        self.assigned_vars = assigned_vars if assigned_vars is not None else []
        self.expanded_wrapper = expanded_wrapper
        self.verified_inline_delete = verified_inline_delete
        self.verified_secret_safe = verified_secret_safe
        self.verified_delete_safe = verified_delete_safe
        self.verified_git_safe = verified_git_safe
        self.verified_sql_safe = verified_sql_safe


class InlineDelete:
    __slots__ = ("targets", "unresolved", "after_cd", "shell", "cwd_override", "source_seg")

    def __init__(
        self,
        targets: list[str],
        unresolved: bool,
        after_cd: bool,
        shell: str,
        cwd_override: str | None = None,
        source_seg: CommandSegment | None = None,
    ) -> None:
        self.targets = targets
        self.unresolved = unresolved
        self.after_cd = after_cd
        self.shell = shell
        self.cwd_override = cwd_override
        self.source_seg = source_seg


class ExpandedPlan:
    __slots__ = (
        "segments",
        "inline_deletes",
        "uncheckable_notes",
        "depth_exceeded_delete",
        "raw_texts",
        "cli_cmd_count",
        "for_item_count",
    )

    def __init__(self) -> None:
        self.segments: list[CommandSegment] = []
        self.inline_deletes: list[InlineDelete] = []
        self.uncheckable_notes: list[str] = []
        self.depth_exceeded_delete: bool = False
        self.raw_texts: list[tuple[str, str, str | None]] = []
        self.cli_cmd_count: int = 0
        self.for_item_count: int = 0


def normalize_cmd_name(raw_name: str) -> str:
    """Normalize command token to lowercase basename without .exe/.cmd/.bat/.com."""
    if not raw_name:
        return ""
    s = raw_name.strip()
    if not s or s.startswith("$"):
        return s.lower()
    # Strip module prefix (Microsoft.PowerShell.Management\Remove-Item) or path
    s = s.replace("/", "\\")
    if "\\" in s:
        base = s.rsplit("\\", 1)[-1]
    else:
        base = s
    low = base.lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if low.endswith(ext) and len(low) > len(ext):
            low = low[: -len(ext)]
            break
    return low


def _is_ps_splat_token(tok: Token) -> bool:
    if tok.quoted or not tok.value:
        return False
    v = tok.value
    return len(v) >= 2 and v[0] == "@" and (v[1].isalpha() or v[1] == "_") and all(
        ch.isalnum() or ch in ("_", ":") for ch in v[1:]
    )


def _find_matching_delim(text: str, start: int, open_ch: str, close_ch: str, shell: str) -> int:
    """Given text[start] == open_ch, return index of matching close_ch or -1."""
    n = len(text)
    depth = 0
    i = start
    in_sq = False
    in_dq = False
    is_ps = shell == "ps"
    while i < n:
        ch = text[i]
        if in_sq:
            if (is_ps and ch in PS_SINGLE_QUOTES) or (not is_ps and ch == "'"):
                if is_ps and i + 1 < n and text[i + 1] in PS_SINGLE_QUOTES:
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if is_ps and ch == "`" and i + 1 < n:
                i += 2
                continue
            if shell == "posix" and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if (is_ps and ch in PS_DOUBLE_QUOTES) or (not is_ps and ch == '"'):
                if is_ps and i + 1 < n and text[i + 1] in PS_DOUBLE_QUOTES:
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if is_ps and ch == "`" and i + 1 < n:
            i += 2
            continue
        if shell == "cmd" and ch == "^" and i + 1 < n:
            i += 2
            continue
        if shell == "posix" and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if (is_ps and ch in PS_SINGLE_QUOTES) or (shell == "posix" and ch == "'"):
            in_sq = True
            i += 1
            continue
        if (is_ps and ch in PS_DOUBLE_QUOTES) or (not is_ps and ch == '"'):
            in_dq = True
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _find_ps_herestring_end(text: str, start: int) -> tuple[int, int, int, bool] | None:
    """If text[start:] begins a PowerShell here-string (@'\\n...\\n'@ or @"\\n...\\n"@),
    return (body_start, body_end, after_end, is_single). Otherwise return None.
    """
    n = len(text)
    if start + 2 >= n or text[start] != "@" or text[start + 1] not in PS_QUOTE_CHARS:
        return None
    is_single = text[start + 1] in PS_SINGLE_QUOTES
    qset = PS_SINGLE_QUOTES if is_single else PS_DOUBLE_QUOTES
    i = start + 2
    while i < n and is_ps_hspace(text[i]):
        i += 1
    if i >= n or text[i] not in _PS_LINE_BREAKS:
        return None
    if text[i] == "\r" and i + 1 < n and text[i + 1] == "\n":
        body_start = i + 2
    else:
        body_start = i + 1

    pos = body_start
    while pos < n:
        if pos + 1 < n and text[pos] in qset and text[pos + 1] == "@":
            body_end = pos
            if body_end > body_start and text[body_end - 1] == "\n":
                body_end -= 1
                if body_end > body_start and text[body_end - 1] == "\r":
                    body_end -= 1
            elif body_end > body_start and text[body_end - 1] == "\r":
                body_end -= 1
            return body_start, body_end, pos + 2, is_single
        while pos < n and text[pos] not in _PS_LINE_BREAKS:
            pos += 1
        if pos >= n:
            break
        if text[pos] == "\r" and pos + 1 < n and text[pos + 1] == "\n":
            pos += 2
        else:
            pos += 1
    return None


def _strip_ps_block_comments(text: str) -> str:
    """Replace unquoted PowerShell <# ... #> block comments with spaces without touching string literals."""
    if "<#" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    in_sq = False
    in_dq = False
    while i < n:
        ch = text[i]
        if in_sq:
            out.append(ch)
            if ch in PS_SINGLE_QUOTES:
                if i + 1 < n and text[i + 1] in PS_SINGLE_QUOTES:
                    out.append(text[i + 1])
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                out.append(ch)
                out.append(text[i + 1])
                i += 2
                continue
            out.append(ch)
            if ch in PS_DOUBLE_QUOTES:
                if i + 1 < n and text[i + 1] in PS_DOUBLE_QUOTES:
                    out.append(text[i + 1])
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "`" and i + 1 < n:
            out.append(ch)
            out.append(text[i + 1])
            i += 2
            continue
        if ch == "@":
            hs = _find_ps_herestring_end(text, i)
            if hs is not None:
                out.append(text[i : hs[2]])
                i = hs[2]
                continue
        if (
            i + 2 < n
            and ch in PS_DASH_CHARS
            and text[i + 1] in PS_DASH_CHARS
            and text[i + 2] == "%"
            and (i == 0 or text[i - 1].isspace())
            and (i + 3 == n or text[i + 3].isspace())
        ):
            end_ln = i + 3
            while end_ln < n and text[end_ln] not in _PS_LINE_BREAKS:
                end_ln += 1
            out.append(text[i:end_ln])
            i = end_ln
            continue
        if ch == "#" and (
            i == 0 or text[i - 1].isspace() or text[i - 1] in (";", "|", "&", "(", "{")
        ):
            end_ln = i + 1
            while end_ln < n and text[end_ln] not in _PS_LINE_BREAKS:
                end_ln += 1
            out.append(text[i:end_ln])
            i = end_ln
            continue
        if ch == "<" and i + 1 < n and text[i + 1] == "#":
            end_c = text.find("#>", i + 2)
            if end_c == -1:
                break
            out.append(" ")
            i = end_c + 2
            continue
        if ch in PS_SINGLE_QUOTES:
            in_sq = True
            out.append(ch)
            i += 1
            continue
        if ch in PS_DOUBLE_QUOTES:
            in_dq = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_ps_return_prefix(text: str) -> str:
    """Strip leading unquoted PowerShell `return` keyword before a pipeline/command."""
    s = text.strip()
    for _ in range(4):
        if len(s) <= 6:
            break
        if s[:6].lower() == "return":
            nxt = s[6]
            if nxt.isspace() or nxt in ("(", "&") or nxt in PS_QUOTE_CHARS:
                s = s[6:].strip()
                continue
        break
    return s


def _is_ps_call_op_prefix(before: str) -> bool:
    """Return True if a single '&' following `before` is PowerShell's call operator rather than PS7 background '&'."""
    if not before:
        return True
    if before.endswith("="):
        return True
    if before.lower() == "return":
        return True
    if all(ch in (".", "&") or ch.isspace() for ch in before):
        return True
    return False


def _extract_ps_embedded_exprs(text: str) -> list[str]:
    """Extract inner bodies of $(...), @(...), unquoted (...), and unquoted {...} in PowerShell text."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_sq = False
    in_dq = False
    while i < n:
        ch = text[i]
        if in_sq:
            if ch in PS_SINGLE_QUOTES:
                if i + 1 < n and text[i + 1] in PS_SINGLE_QUOTES:
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                end = _find_matching_delim(text, i + 1, "(", ")", "ps")
                if end != -1:
                    inner = text[i + 2 : end].strip()
                    if inner:
                        out.append(inner)
                    i = end + 1
                    continue
            if ch in PS_DOUBLE_QUOTES:
                if i + 1 < n and text[i + 1] in PS_DOUBLE_QUOTES:
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "`" and i + 1 < n:
            i += 2
            continue
        if ch == "@":
            hs = _find_ps_herestring_end(text, i)
            if hs is not None:
                b0, b1, after_end, is_sq = hs
                if not is_sq:
                    # Double-quoted here-string still evaluates embedded $(...)
                    body = text[b0:b1]
                    j = 0
                    bn = len(body)
                    while j < bn:
                        if body[j] == "`" and j + 1 < bn:
                            j += 2
                            continue
                        if body[j] == "$" and j + 1 < bn and body[j + 1] == "(":
                            end = _find_matching_delim(body, j + 1, "(", ")", "ps")
                            if end != -1:
                                inner = body[j + 2 : end].strip()
                                if inner:
                                    out.append(inner)
                                j = end + 1
                                continue
                        j += 1
                i = after_end
                continue
        if ch in PS_SINGLE_QUOTES:
            in_sq = True
            i += 1
            continue
        if ch in PS_DOUBLE_QUOTES:
            in_dq = True
            i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in (";", "|", "&", "(", "{")):
            end_ln = i + 1
            while end_ln < n and text[end_ln] not in _PS_LINE_BREAKS:
                end_ln += 1
            if end_ln >= n:
                break
            i = end_ln + 1
            continue
        if ch == "<" and i + 1 < n and text[i + 1] == "#":
            end_c = text.find("#>", i + 2)
            if end_c == -1:
                break
            i = end_c + 2
            continue
        if ch in ("$", "@") and i + 1 < n and text[i + 1] == "(":
            end = _find_matching_delim(text, i + 1, "(", ")", "ps")
            if end != -1:
                inner = text[i + 2 : end].strip()
                if inner:
                    out.append(inner)
                i = end + 1
                continue
        if ch == "(":
            end = _find_matching_delim(text, i, "(", ")", "ps")
            if end != -1:
                inner = text[i + 1 : end].strip()
                if inner:
                    out.append(inner)
                i = end + 1
                continue
        if ch == "{" and (i == 0 or text[i - 1] != "$"):
            end = _find_matching_delim(text, i, "{", "}", "ps")
            if end != -1:
                inner = text[i + 1 : end].strip()
                if inner:
                    out.append(inner)
                i = end + 1
                continue
        i += 1
    return out


def _strip_ps_outer_parens(text: str) -> str:
    """Strip balanced outer (...) wrappers around a whole PowerShell expression."""
    s = text.strip()
    while (
        s.startswith("(")
        and s.endswith(")")
        and _find_matching_delim(s, 0, "(", ")", "ps") == len(s) - 1
    ):
        inner = s[1:-1].strip()
        if not inner:
            break
        s = inner
    return s


def _extract_ps_assignments(raw_seg: str, toks: list[Token]) -> list[tuple[str, str]]:
    """Extract PowerShell variable assignments ($p='...', Set-Variable p '...') from a raw segment."""
    out: list[tuple[str, str]] = []
    s = _strip_ps_return_prefix(raw_seg).strip()
    if "=" in s and s.startswith(("$", "[")):
        assign_re = _get_ps_assign_re()
        m = assign_re.match(s)
        if m:
            lhs = s[: m.end()]
            rhs = s[m.end() :].strip()
            names = [
                normalize_ps_var_name(g1 or g2)
                for g1, g2 in re.findall(r"\$(?:\{([^}]+)\}|([A-Za-z_][A-Za-z0-9_:]*))", lhs)
                if (g1 or g2)
            ]
            if len(names) == 1 and rhs:
                out.append((names[0], rhs))
            elif len(names) > 1 and rhs:
                rhs_items = _split_ps_expr_items(rhs, split_semicolon=False)
                for idx, nm in enumerate(names):
                    if idx < len(rhs_items):
                        out.append((nm, rhs_items[idx]))
                    else:
                        out.append((nm, rhs))
            return out
    if toks:
        cname = normalize_cmd_name(toks[0].value)
        if cname in ("set-variable", "sv", "new-variable", "nv"):
            vname = ""
            vval = ""
            positionals: list[Token] = []
            args = toks[1:]
            i = 0
            while i < len(args):
                t = args[i]
                v = t.value
                vl = v.lower()
                if vl.startswith("-"):
                    nm, sep, _ = vl[1:].partition(":")
                    if nm in ("n", "name") or (len(nm) >= 2 and "name".startswith(nm)):
                        if sep:
                            vt = split_ps_colon_value(t)
                            if vt is not None:
                                vname = vt.value.strip().lstrip("$")
                            i += 1
                        elif i + 1 < len(args):
                            vname = args[i + 1].value.strip().lstrip("$")
                            i += 2
                        else:
                            i += 1
                        continue
                    if nm in ("v", "val", "value") or (len(nm) >= 2 and "value".startswith(nm)):
                        if sep:
                            vt = split_ps_colon_value(t)
                            if vt is not None:
                                vval = vt.raw
                            i += 1
                        elif i + 1 < len(args):
                            vval = args[i + 1].raw
                            i += 2
                        else:
                            i += 1
                        continue
                    if nm in ("sc", "scope", "visibility", "option", "desc", "description") or (
                        len(nm) >= 2 and "scope".startswith(nm)
                    ):
                        if not sep and i + 1 < len(args):
                            i += 2
                        else:
                            i += 1
                        continue
                    i += 1
                    continue
                positionals.append(t)
                i += 1
            if not vname and positionals:
                vname = positionals[0].value.strip().lstrip("$")
                if not vval and len(positionals) >= 2:
                    vval = positionals[1].raw
            elif vname and not vval and positionals:
                vval = positionals[0].raw
            if vname and vval:
                out.append((normalize_ps_var_name(vname), vval))
    return out


def _extract_cmd_assignments(raw_seg: str, toks: list[Token]) -> list[tuple[str, str]]:
    """Extract cmd `set VAR=VAL` / `set "VAR=VAL"` assignments."""
    if not toks or normalize_cmd_name(toks[0].value) != "set" or len(toks) < 2:
        return []
    s = raw_seg.strip()
    while s.startswith("@"):
        s = s[1:].lstrip()
    kw, _, pos, _ = _scan_cmd_raw_token(s, 0)
    if kw.lower() != "set":
        return []
    rest = s[pos:].strip()
    if rest.lower().startswith("/p ") or rest.lower().startswith("/p\t"):
        return []
    if rest.lower().startswith("/a ") or rest.lower().startswith("/a\t"):
        rest = rest[2:].strip()
    if not rest:
        return []
    if rest.startswith('"'):
        end_q = rest.find('"', 1)
        if end_q != -1:
            rest = rest[1:end_q]
        else:
            rest = rest[1:]
    if "=" not in rest:
        return []
    lhs, _, rhs = rest.partition("=")
    vname = lhs.strip()
    if not vname or not all(ch.isalnum() or ch in "_-()." for ch in vname):
        return []
    return [(vname.lower(), rhs)]


def _extract_posix_assignments(toks: list[Token]) -> list[tuple[str, str]]:
    """Extract POSIX `p=.env` / `export p=.env` / `local p=.env` assignments."""
    out: list[tuple[str, str]] = []
    i = 0
    if toks and not toks[0].quoted and toks[0].value in ("export", "local", "readonly", "declare", "typeset"):
        i = 1
        while i < len(toks) and not toks[i].quoted and toks[i].value.startswith("-"):
            i += 1
    while i < len(toks):
        v = toks[i].value
        if "=" not in v or toks[i].quoted:
            break
        lhs, _, rhs = v.partition("=")
        if lhs and (lhs[0].isalpha() or lhs[0] == "_") and all(ch.isalnum() or ch == "_" for ch in lhs):
            out.append((lhs, rhs))
            i += 1
            continue
        break
    return out


def _strip_ps_assignment_prefix(text: str) -> str:
    """Strip PowerShell assignment LHS ($v = ..., [type]$v += ..., $a, $b = ...) to inspect RHS."""
    s = text.strip()
    if "=" not in s or not s.startswith(("$", "[")):
        return s
    assign_re = _get_ps_assign_re()
    for _ in range(8):
        if "=" not in s or not s.startswith(("$", "[")):
            break
        m = assign_re.match(s)
        if not m:
            break
        s = s[m.end() :].strip()
    return s


def _extract_posix_embedded_exprs(text: str) -> list[str]:
    """Extract inner bodies of $(...) and `...` in POSIX shell text."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_sq = False
    in_dq = False
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                end = _find_matching_delim(text, i + 1, "(", ")", "posix")
                if end != -1:
                    inner = text[i + 2 : end].strip()
                    if inner:
                        out.append(inner)
                    i = end + 1
                    continue
            if ch == "`":
                end = text.find("`", i + 1)
                if end != -1:
                    inner = text[i + 1 : end].strip()
                    if inner:
                        out.append(inner)
                    i = end + 1
                    continue
            if ch == '"':
                in_dq = False
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            end = _find_matching_delim(text, i + 1, "(", ")", "posix")
            if end != -1:
                inner = text[i + 2 : end].strip()
                if inner:
                    out.append(inner)
                i = end + 1
                continue
        if ch == "`":
            end = text.find("`", i + 1)
            if end != -1:
                inner = text[i + 1 : end].strip()
                if inner:
                    out.append(inner)
                i = end + 1
                continue
        i += 1
    return out


def _split_ps_raw_segments(text: str) -> list[tuple[str, bool]]:
    """Split PowerShell text into (raw_segment, has_pipe_in) pairs."""
    out: list[tuple[str, bool]] = []
    n = len(text)
    i = 0
    seg_start = 0
    in_sq = False
    in_dq = False
    paren_depth = 0
    brace_depth = 0
    pipe_in = False

    while i < n:
        ch = text[i]
        if in_sq:
            if ch in PS_SINGLE_QUOTES:
                if i + 1 < n and text[i + 1] in PS_SINGLE_QUOTES:
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch in PS_DOUBLE_QUOTES:
                if i + 1 < n and text[i + 1] in PS_DOUBLE_QUOTES:
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "`" and i + 1 < n:
            if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                i += 3
                continue
            i += 2
            continue
        if ch == "@":
            hs = _find_ps_herestring_end(text, i)
            if hs is not None:
                i = hs[2]
                continue
        if ch in PS_SINGLE_QUOTES:
            in_sq = True
            i += 1
            continue
        if ch in PS_DOUBLE_QUOTES:
            in_dq = True
            i += 1
            continue
        if paren_depth == 0 and brace_depth == 0:
            if ch == "#" and (i == seg_start or text[i - 1].isspace()):
                raw_seg = text[seg_start:i].strip()
                if raw_seg:
                    out.append((raw_seg, pipe_in))
                    pipe_in = False
                end_ln = i + 1
                while end_ln < n and text[end_ln] not in _PS_LINE_BREAKS:
                    end_ln += 1
                if end_ln >= n:
                    return out
                i = end_ln + 1
                seg_start = i
                continue
            if ch == "<" and i + 1 < n and text[i + 1] == "#":
                end_c = text.find("#>", i + 2)
                if end_c == -1:
                    break
                i = end_c + 2
                continue
            if ch == ";" or ch in _PS_LINE_BREAKS:
                raw_seg = text[seg_start:i].strip()
                if raw_seg:
                    out.append((raw_seg, pipe_in))
                pipe_in = False
                i += 1
                seg_start = i
                continue
            if ch == "&":
                if i + 1 < n and text[i + 1] == "&":
                    raw_seg = text[seg_start:i].strip()
                    if raw_seg:
                        out.append((raw_seg, pipe_in))
                    pipe_in = False
                    i += 2
                    seg_start = i
                    continue
                # Redirection such as 2>&1 or *>&1
                if i > seg_start and text[i - 1] == ">":
                    i += 1
                    continue
                # Single '&' is PS7 background statement separator unless in call-operator position
                before = text[seg_start:i].strip()
                if not _is_ps_call_op_prefix(before):
                    out.append((before, pipe_in))
                    pipe_in = False
                    i += 1
                    seg_start = i
                    continue
            if ch == "|":
                is_or = i + 1 < n and text[i + 1] == "|"
                raw_seg = text[seg_start:i].strip()
                if raw_seg:
                    out.append((raw_seg, pipe_in))
                pipe_in = not is_or
                i += 2 if is_or else 1
                seg_start = i
                continue
        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
        i += 1

    tail = text[seg_start:].strip()
    if tail:
        out.append((tail, pipe_in))
    return out


def _ps_unescape_char(ch: str) -> str:
    if ch == "n":
        return "\n"
    if ch == "r":
        return "\r"
    if ch == "t":
        return "\t"
    if ch == "0":
        return "\0"
    return ch


def tokenize_ps(segment: str) -> tuple[list[Token], list[str]]:
    """Tokenize a single PowerShell command segment, handling backticks, Unicode quotes/dashes/spaces, and --%."""
    tokens: list[Token] = []
    redirs_in: list[str] = []
    n = len(segment)
    i = 0

    while i < n:
        while i < n and is_ps_hspace(segment[i]):
            i += 1
        if i >= n:
            break

        # Stop-parsing marker --% (including Unicode dashes)
        if (
            i + 2 < n
            and segment[i] in PS_DASH_CHARS
            and segment[i + 1] in PS_DASH_CHARS
            and segment[i + 2] == "%"
            and (i + 3 == n or segment[i + 3].isspace())
        ):
            rest = segment[i + 3 :].strip()
            if rest:
                cmd_toks, cmd_redirs = tokenize_cmd(rest)
                tokens.extend(cmd_toks)
                redirs_in.extend(cmd_redirs)
            break

        # Leading call (&) or dot-source (.) operator, even when spaceless (&'gc', &"rm", &gc, .'gc')
        at_cmd_pos = (not tokens) or all((not t.quoted) and t.value in ("&", ".") for t in tokens)
        if at_cmd_pos:
            if segment[i] == "&":
                tokens.append(Token("&", "&", False, ""))
                i += 1
                continue
            if (
                segment[i] == "."
                and i + 1 < n
                and (
                    is_ps_hspace(segment[i + 1])
                    or segment[i + 1] in PS_QUOTE_CHARS
                    or segment[i + 1] in ("(", "{", "$", "&")
                )
            ):
                tokens.append(Token(".", ".", False, ""))
                i += 1
                continue

        # Output redirection: >, >>, 2>, 2>>, 2>&1, *>&1, etc.
        if (
            segment[i] == ">"
            or (
                segment[i] in ("1", "2", "3", "4", "5", "6", "*")
                and i + 1 < n
                and segment[i + 1] == ">"
            )
        ):
            if segment[i] != ">":
                i += 1
            if i < n and segment[i] == ">":
                i += 1
            if i < n and segment[i] == ">":
                i += 1
            if i < n and segment[i] == "&":
                i += 1
                while i < n and segment[i].isdigit():
                    i += 1
                continue
            while i < n and is_ps_hspace(segment[i]):
                i += 1
            if i < n:
                _, next_i, _, _ = _read_ps_token(segment, i)
                i = next_i
            continue

        # Redirection operator
        if segment[i] == "<":
            i += 1
            while i < n and is_ps_hspace(segment[i]):
                i += 1
            if i < n:
                t_val, next_i, _, _ = _read_ps_token(segment, i)
                if t_val:
                    redirs_in.append(t_val)
                i = next_i
            continue

        start = i
        val, next_i, quoted, qchar = _read_ps_token(segment, i)
        raw = segment[start:next_i]
        if raw:
            tokens.append(Token(val, raw, quoted, qchar))
        i = next_i

    return tokens, redirs_in


def _read_ps_token(s: str, start: int) -> tuple[str, int, bool, str]:
    n = len(s)
    i = start
    buf: list[str] = []
    whole_quoted = False
    qchar = ""

    if i < n and s[i] == "@":
        hs = _find_ps_herestring_end(s, i)
        if hs is not None:
            b0, b1, after_end, is_sq = hs
            if after_end == n or is_ps_hspace(s[after_end]) or s[after_end] in (">", "<"):
                return s[b0:b1], after_end, True, ("'" if is_sq else '"')

    if i < n and s[i] in PS_QUOTE_CHARS:
        is_single = s[i] in PS_SINGLE_QUOTES
        norm_qc = "'" if is_single else '"'
        q_start = i
        i += 1
        inner: list[str] = []
        while i < n:
            ch = s[i]
            if is_single:
                if ch in PS_SINGLE_QUOTES:
                    if i + 1 < n and s[i + 1] in PS_SINGLE_QUOTES:
                        inner.append(s[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                inner.append(ch)
                i += 1
            else:
                if ch == "`" and i + 1 < n:
                    inner.append(_ps_unescape_char(s[i + 1]))
                    i += 2
                    continue
                if ch in PS_DOUBLE_QUOTES:
                    if i + 1 < n and s[i + 1] in PS_DOUBLE_QUOTES:
                        inner.append(s[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                inner.append(ch)
                i += 1
        if i == n or is_ps_hspace(s[i]) or s[i] in (">", "<"):
            return "".join(inner), i, True, norm_qc
        # Quoted prefix followed directly by more chars (e.g. "a","b") -> parse as composite raw token
        i = q_start

    in_sq = False
    in_dq = False
    paren_depth = 0
    brace_depth = 0
    while i < n:
        ch = s[i]
        if in_sq:
            if ch in PS_SINGLE_QUOTES:
                if i + 1 < n and s[i + 1] in PS_SINGLE_QUOTES:
                    buf.append(s[i + 1])
                    i += 2
                    continue
                in_sq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                buf.append(_ps_unescape_char(s[i + 1]))
                i += 2
                continue
            if ch in PS_DOUBLE_QUOTES:
                if i + 1 < n and s[i + 1] in PS_DOUBLE_QUOTES:
                    buf.append(s[i + 1])
                    i += 2
                    continue
                in_dq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        if paren_depth == 0 and brace_depth == 0 and (is_ps_hspace(ch) or ch in (">", "<")):
            break
        if ch == "`" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "\r" and i + 2 < n and s[i + 2] == "\n":
                i += 3
                continue
            if nxt in _PS_LINE_BREAKS:
                i += 2
                continue
            buf.append(_ps_unescape_char(nxt))
            i += 2
            continue
        if ch in PS_SINGLE_QUOTES:
            in_sq = True
            i += 1
            continue
        if ch in PS_DOUBLE_QUOTES:
            in_dq = True
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")" and paren_depth > 0:
            paren_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == "}" and brace_depth > 0:
            brace_depth -= 1
            buf.append(ch)
            i += 1
            continue
        buf.append(ch)
        i += 1

    val = "".join(buf)
    if not whole_quoted and start < n and s[start] in PS_DASH_CHARS:
        val = normalize_ps_param_dashes(val)
    return val, i, whole_quoted, qchar


def split_ps_comma_items(tok: Token) -> list[Token]:
    """Split a PowerShell token on top-level unquoted commas (preserving (...) and {...})."""
    if tok.quoted:
        return [tok]
    raw = tok.raw
    if "," not in raw:
        return [tok]

    parts: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    paren_depth = 0
    brace_depth = 0
    n = len(raw)
    i = 0
    while i < n:
        ch = raw[i]
        if in_sq:
            cur.append(ch)
            if ch in PS_SINGLE_QUOTES:
                if i + 1 < n and raw[i + 1] in PS_SINGLE_QUOTES:
                    cur.append(raw[i + 1])
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                cur.append(ch)
                cur.append(raw[i + 1])
                i += 2
                continue
            cur.append(ch)
            if ch in PS_DOUBLE_QUOTES:
                if i + 1 < n and raw[i + 1] in PS_DOUBLE_QUOTES:
                    cur.append(raw[i + 1])
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "`" and i + 1 < n:
            cur.append(ch)
            cur.append(raw[i + 1])
            i += 2
            continue
        if ch in PS_SINGLE_QUOTES:
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch in PS_DOUBLE_QUOTES:
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch == ")" and paren_depth > 0:
            paren_depth -= 1
            cur.append(ch)
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch == "}" and brace_depth > 0:
            brace_depth -= 1
            cur.append(ch)
            i += 1
            continue
        if ch == "," and paren_depth == 0 and brace_depth == 0:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))

    result: list[Token] = []
    for p in parts:
        ps = p.strip()
        if not ps:
            continue
        val, _, quoted, qchar = _read_ps_token(ps, 0)
        result.append(Token(val, ps, quoted, qchar))
    return result


def _split_ps_expr_items(body: str, split_semicolon: bool = False) -> list[str]:
    """Split PS array/group inner body on top-level commas (and optionally ; / newlines)."""
    parts: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    paren_depth = 0
    brace_depth = 0
    n = len(body)
    i = 0
    while i < n:
        ch = body[i]
        if in_sq:
            cur.append(ch)
            if ch in PS_SINGLE_QUOTES:
                if i + 1 < n and body[i + 1] in PS_SINGLE_QUOTES:
                    cur.append(body[i + 1])
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                cur.append(ch)
                cur.append(body[i + 1])
                i += 2
                continue
            cur.append(ch)
            if ch in PS_DOUBLE_QUOTES:
                if i + 1 < n and body[i + 1] in PS_DOUBLE_QUOTES:
                    cur.append(body[i + 1])
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue
        if ch == "`" and i + 1 < n:
            cur.append(ch)
            cur.append(body[i + 1])
            i += 2
            continue
        if ch in PS_SINGLE_QUOTES:
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch in PS_DOUBLE_QUOTES:
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch == ")" and paren_depth > 0:
            paren_depth -= 1
            cur.append(ch)
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch == "}" and brace_depth > 0:
            brace_depth -= 1
            cur.append(ch)
            i += 1
            continue
        if paren_depth == 0 and brace_depth == 0:
            if ch == "," or (split_semicolon and (ch == ";" or ch in _PS_LINE_BREAKS)):
                s = "".join(cur).strip()
                if s:
                    parts.append(s)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _unwrap_ps_expr_item(raw_item: str, depth: int = 0) -> list[Token]:
    """Unwrap an item inside PowerShell expression mode ((...) or @(...)).

    Returns literal/variable Tokens when statically resolvable; dynamic expressions
    stay wrapped with leading '(' and quoted=False so downstream marks them unresolved.
    """
    s = raw_item.strip()
    if not s:
        return []
    if depth > 4:
        return [Token(f"({s})", s, False, "")]

    # Quoted string literal covering the entire item
    if s[0] in PS_QUOTE_CHARS:
        val, end_i, quoted, qchar = _read_ps_token(s, 0)
        if quoted and end_i == len(s):
            return [Token(val, s, True, qchar)]

    # Array subexpression @(...)
    if (
        s.startswith("@(")
        and s.endswith(")")
        and _find_matching_delim(s, 1, "(", ")", "ps") == len(s) - 1
    ):
        inner = s[2:-1].strip()
        if not inner:
            return []
        pieces = _split_ps_expr_items(inner, split_semicolon=True)
        out: list[Token] = []
        for piece in pieces:
            out.extend(_unwrap_ps_expr_item(piece, depth + 1))
        return out

    # Parenthesized grouping (...)
    if (
        s.startswith("(")
        and s.endswith(")")
        and _find_matching_delim(s, 0, "(", ")", "ps") == len(s) - 1
    ):
        inner = s[1:-1].strip()
        if not inner:
            return [Token(s, s, False, "")]
        pieces = _split_ps_expr_items(inner, split_semicolon=False)
        if len(pieces) > 1:
            out = []
            for piece in pieces:
                out.extend(_unwrap_ps_expr_item(piece, depth + 1))
            return out
        return _unwrap_ps_expr_item(inner, depth + 1)

    # Static string concatenation like 'C:\' + 'Outside'
    if "+" in s:
        collapsed = _collapse_static_ps_concat(s)
        if collapsed != s:
            has_dq = any(ch in PS_DOUBLE_QUOTES for ch in s)
            return [Token(collapsed, s, True, '"' if has_dq else "'")]

    # Pure variable reference ($env:TEMP expands; $dir stays unresolved)
    if s.startswith("$") and _get_ps_pure_var_re().match(s):
        return [Token(s, s, False, "")]

    # Dynamic PS expression (e.g. Get-Foo, Join-Path a b) -> unresolved marker
    return [Token(f"({s})", s, False, "")]


def expand_ps_target_tokens(tok: Token) -> list[Token]:
    """Expand a PowerShell target argument token across commas, (...) groups, and @(...) arrays."""
    out: list[Token] = []
    for sub in split_ps_comma_items(tok):
        if sub.quoted:
            out.append(sub)
            continue
        raw = sub.raw.strip()
        if (
            raw.startswith("@(")
            and raw.endswith(")")
            and _find_matching_delim(raw, 1, "(", ")", "ps") == len(raw) - 1
        ) or (
            raw.startswith("(")
            and raw.endswith(")")
            and _find_matching_delim(raw, 0, "(", ")", "ps") == len(raw) - 1
        ):
            out.extend(_unwrap_ps_expr_item(raw, 0))
        else:
            out.append(sub)
    return out


def split_ps_colon_value(tok: Token) -> Token | None:
    """Extract the raw argument Token after ':' in a colon-bound PS parameter (e.g. -Pa:'a','b')."""
    raw = tok.raw
    colon_idx = raw.find(":")
    if colon_idx == -1:
        return None
    raw_val = raw[colon_idx + 1 :]
    if not raw_val:
        return None
    val, _, quoted, qchar = _read_ps_token(raw_val, 0)
    return Token(val, raw_val, quoted, qchar)


def _strip_cmd_outer_parens(text: str) -> str:
    """Strip balanced outer (...) wrappers around a whole cmd.exe block."""
    s = text.strip()
    while (
        s.startswith("(")
        and s.endswith(")")
        and _find_matching_delim(s, 0, "(", ")", "cmd") == len(s) - 1
    ):
        inner = s[1:-1].strip()
        if not inner:
            break
        s = inner
    return s


def _split_cmd_raw_segments(text: str) -> list[tuple[str, bool]]:
    """Split cmd.exe text into (raw_segment, has_pipe_in) pairs, respecting ^ escapes, quotes, and balanced (...)."""
    out: list[tuple[str, bool]] = []
    n = len(text)
    i = 0
    seg_start = 0
    in_dq = False
    pipe_in = False

    while i < n:
        ch = text[i]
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
        if ch == "(":
            end_p = _find_matching_delim(text, i, "(", ")", "cmd")
            if end_p != -1:
                i = end_p + 1
                continue
        if ch in ("\n", "\r"):
            raw_seg = text[seg_start:i].strip()
            if raw_seg:
                out.append((raw_seg, pipe_in))
            pipe_in = False
            i += 1
            seg_start = i
            continue
        if ch == "&":
            # Ignore redirection like 2>&1 or >&2
            if i > seg_start and text[i - 1] == ">":
                i += 1
                continue
            is_and = i + 1 < n and text[i + 1] == "&"
            raw_seg = text[seg_start:i].strip()
            if raw_seg:
                out.append((raw_seg, pipe_in))
            pipe_in = False
            i += 2 if is_and else 1
            seg_start = i
            continue
        if ch == "|":
            is_or = i + 1 < n and text[i + 1] == "|"
            raw_seg = text[seg_start:i].strip()
            if raw_seg:
                out.append((raw_seg, pipe_in))
            pipe_in = not is_or
            i += 2 if is_or else 1
            seg_start = i
            continue
        i += 1

    tail = text[seg_start:].strip()
    if tail:
        out.append((tail, pipe_in))
    return out


_CMD_COMPARE_OPS = frozenset({"equ", "neq", "lss", "leq", "gtr", "geq"})


def _scan_cmd_raw_token(s: str, pos: int) -> tuple[str, int, int, bool]:
    """Scan one cmd token starting at or after pos, returning (raw_text, start, end, has_unquoted_eqeq)."""
    n = len(s)
    while pos < n and s[pos] in (" ", "\t"):
        pos += 1
    if pos >= n:
        return "", pos, pos, False
    start = pos
    i = pos
    in_dq = False
    has_unquoted_eqeq = False
    while i < n:
        ch = s[i]
        if in_dq:
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch in (" ", "\t"):
            break
        if ch == "(" and i > start:
            break
        if ch == "^" and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "=" and i + 1 < n and s[i + 1] == "=":
            has_unquoted_eqeq = True
            i += 2
            continue
        i += 1
    return s[start:i], start, i, has_unquoted_eqeq


def _split_cmd_unquoted_eqeq(raw_tok: str) -> tuple[str, str] | None:
    """Split raw_tok on its first unquoted '==', returning (lhs, rhs) or None."""
    n = len(raw_tok)
    i = 0
    in_dq = False
    while i < n:
        ch = raw_tok[i]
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
        if ch == "=" and i + 1 < n and raw_tok[i + 1] == "=":
            return raw_tok[:i], raw_tok[i + 2 :]
        i += 1
    return None


def _parse_cmd_if_branches(raw_seg: str) -> tuple[list[str], bool]:
    """Parse cmd.exe IF statement into executable branch command strings.

    Returns (branches, ok). When ok is False, the IF statement cannot be reliably parsed (A-UNCHK).
    """
    s = raw_seg.strip()
    while s.startswith("@"):
        s = s[1:].lstrip()
    kw, _, pos, _ = _scan_cmd_raw_token(s, 0)
    if kw.lower() != "if":
        return [], False

    # Optional /I and NOT modifiers in either order
    for _ in range(3):
        tok, _, next_pos, _ = _scan_cmd_raw_token(s, pos)
        tl = tok.lower()
        if tl in ("/i", "not"):
            pos = next_pos
            continue
        break

    head, _, next_pos, has_eq = _scan_cmd_raw_token(s, pos)
    if not head:
        return [], False
    hl = head.lower()

    if hl in ("exist", "defined", "errorlevel", "cmdextversion"):
        arg_tok, _, pos2, _ = _scan_cmd_raw_token(s, next_pos)
        if not arg_tok:
            return [], False
        pos = pos2
    elif has_eq:
        parts = _split_cmd_unquoted_eqeq(head)
        if parts is None or not parts[0]:
            return [], False
        _, rhs = parts
        if rhs:
            pos = next_pos
        else:
            rhs_tok, _, pos2, _ = _scan_cmd_raw_token(s, next_pos)
            if not rhs_tok:
                return [], False
            pos = pos2
    else:
        op_tok, _, op_end, op_eq = _scan_cmd_raw_token(s, next_pos)
        if not op_tok:
            return [], False
        opl = op_tok.lower()
        if op_tok == "==" or opl in _CMD_COMPARE_OPS:
            rhs_tok, _, pos2, _ = _scan_cmd_raw_token(s, op_end)
            if not rhs_tok:
                return [], False
            pos = pos2
        elif op_eq and op_tok.startswith("==") and len(op_tok) > 2:
            pos = op_end
        else:
            return [], False

    rest = s[pos:].strip()
    if not rest:
        return [], False

    if rest.startswith("("):
        end_p = _find_matching_delim(rest, 0, "(", ")", "cmd")
        if end_p == -1:
            return [], False
        true_body = rest[1:end_p].strip()
        after = rest[end_p + 1 :].strip()
        branches: list[str] = []
        if true_body:
            branches.append(true_body)
        if not after:
            return branches, True
        else_kw, _, else_pos, _ = _scan_cmd_raw_token(after, 0)
        if else_kw.lower() != "else":
            return [], False
        else_rest = after[else_pos:].strip()
        if not else_rest:
            return [], False
        if else_rest.startswith("("):
            end_e = _find_matching_delim(else_rest, 0, "(", ")", "cmd")
            if end_e == -1 or else_rest[end_e + 1 :].strip():
                return [], False
            else_body = else_rest[1:end_e].strip()
            if else_body:
                branches.append(else_body)
        else:
            branches.append(else_rest)
        return branches, True

    return [rest], True


def _is_cmd_for_var(tok: str) -> bool:
    if len(tok) == 2 and tok[0] == "%" and tok[1].isalpha():
        return True
    if len(tok) == 3 and tok.startswith("%%") and tok[2].isalpha():
        return True
    return False


def _normalize_cmd_for_set(in_set: str) -> str:
    """Replace unquoted cmd FOR set separators (',', ';', '=') with spaces."""
    out: list[str] = []
    n = len(in_set)
    i = 0
    in_dq = False
    while i < n:
        ch = in_set[i]
        if in_dq:
            if ch == '"':
                in_dq = False
            out.append(ch)
            i += 1
            continue
        if ch == "^" and i + 1 < n:
            out.append(ch)
            out.append(in_set[i + 1])
            i += 2
            continue
        if ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
            continue
        if ch in (",", ";", "="):
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def strip_leading_cmd_call(raw: str, shell: str = "cmd") -> tuple[str, int, bool]:
    """Strip one or more leading cmd `call` wrapper prefixes (case-insensitive).

    Returns (remaining_text, stripped_count, exceeded_chain_limit).
    Handles cmd `@` echo-suppression, cmd `^` escapes (e.g. `c^all`), and PS backticks (`ca`ll`).
    """
    cur = raw.strip()
    count = 0
    while cur:
        if shell == "cmd":
            while cur.startswith("@"):
                cur = cur[1:].lstrip()
            if not cur:
                break
            tok, _, end_pos, _ = _scan_cmd_raw_token(cur, 0)
            if not tok:
                break
            unquoted = tok.replace('"', "")
            # Unescape cmd '^' escapes inside token
            chars: list[str] = []
            j = 0
            while j < len(unquoted):
                if unquoted[j] == "^" and j + 1 < len(unquoted):
                    chars.append(unquoted[j + 1])
                    j += 2
                else:
                    chars.append(unquoted[j])
                    j += 1
            word = "".join(chars).lower()
            if word != "call":
                break
            if end_pos < len(cur) and cur[end_pos] not in (" ", "\t"):
                break
        else:
            val, end_pos, quoted, _ = _read_ps_token(cur, 0)
            if quoted or val.lower() != "call":
                break
            if end_pos < len(cur) and not is_ps_hspace(cur[end_pos]):
                break

        count += 1
        if count > _MAX_CHAINED_CALLS:
            return cur, count, True
        cur = cur[end_pos:].strip()
    return cur, count, False


def _parse_cmd_for_body(
    raw_seg: str,
) -> tuple[str | None, str | None, list[str], str | None, str | None, list[str], bool]:
    """Parse cmd.exe FOR loop.

    Returns (body, loop_var, static_items, r_root_cwd, f_inner_cmd, f_read_files, ok).
    When ok is False, the FOR statement cannot be reliably parsed (A-UNCHK).
    """
    s = raw_seg.strip()
    while s.startswith("@"):
        s = s[1:].lstrip()
    kw, _, pos, _ = _scan_cmd_raw_token(s, 0)
    if kw.lower() != "for":
        return None, None, [], None, None, [], False

    is_f = False
    is_l = False
    is_r = False
    usebackq = False
    r_root: str | None = None

    # Parse optional FOR flags (/D, /L, /R [path], /F ["options"])
    for _ in range(4):
        tok, _, next_pos, _ = _scan_cmd_raw_token(s, pos)
        if not tok:
            return None, None, [], None, None, [], False
        tl = tok.lower()
        if tl == "/d":
            pos = next_pos
            continue
        if tl == "/l":
            is_l = True
            pos = next_pos
            continue
        if tl == "/r":
            is_r = True
            pos = next_pos
            nxt, _, nxt_end, _ = _scan_cmd_raw_token(s, pos)
            if nxt and not _is_cmd_for_var(nxt) and not nxt.startswith("/"):
                r_root = _strip_outer_quotes(nxt)
                pos = nxt_end
            continue
        if tl == "/f":
            is_f = True
            pos = next_pos
            nxt, _, nxt_end, _ = _scan_cmd_raw_token(s, pos)
            if nxt and nxt.startswith('"'):
                if "usebackq" in nxt.lower():
                    usebackq = True
                pos = nxt_end
            continue
        break

    var_tok, _, pos, _ = _scan_cmd_raw_token(s, pos)
    if not _is_cmd_for_var(var_tok):
        return None, None, [], None, None, [], False

    in_kw, _, pos, _ = _scan_cmd_raw_token(s, pos)
    if in_kw.lower() != "in":
        return None, None, [], None, None, [], False

    n = len(s)
    while pos < n and s[pos] in (" ", "\t"):
        pos += 1
    if pos >= n or s[pos] != "(":
        return None, None, [], None, None, [], False
    end_set = _find_matching_delim(s, pos, "(", ")", "cmd")
    if end_set == -1:
        return None, None, [], None, None, [], False
    in_set = s[pos + 1 : end_set].strip()
    pos = end_set + 1

    do_kw, _, pos, _ = _scan_cmd_raw_token(s, pos)
    if do_kw.lower() != "do":
        return None, None, [], None, None, [], False

    body = s[pos:].strip()
    if not body:
        return None, None, [], None, None, [], False
    if body.startswith("("):
        end_b = _find_matching_delim(body, 0, "(", ")", "cmd")
        if end_b == -1 or body[end_b + 1 :].strip():
            return None, None, [], None, None, [], False
        body = body[1:end_b].strip()
        if not body:
            return None, None, [], None, None, [], False

    f_inner_cmd: str | None = None
    f_read_files: list[str] = []
    static_items: list[str] = []
    if is_f and in_set:
        if len(in_set) >= 2 and in_set[0] == "'" and in_set[-1] == "'" and not usebackq:
            f_inner_cmd = in_set[1:-1].strip()
        elif len(in_set) >= 2 and in_set[0] == "`" and in_set[-1] == "`" and usebackq:
            f_inner_cmd = in_set[1:-1].strip()
        elif len(in_set) >= 2 and in_set[0] == '"' and in_set[-1] == '"' and not usebackq:
            # Literal string input without usebackq (not a file read)
            pass
        elif len(in_set) >= 2 and in_set[0] == "'" and in_set[-1] == "'" and usebackq:
            # Literal string input with usebackq (not a file read)
            pass
        else:
            # Native FOR /F file-reading set (unquoted files; or unquoted/"..." files under usebackq)
            set_toks, _ = tokenize_cmd(_normalize_cmd_for_set(in_set))
            for st in set_toks:
                if st.value.strip():
                    f_read_files.append(st.value.strip())
    elif not is_l and in_set:
        set_toks, _ = tokenize_cmd(_normalize_cmd_for_set(in_set))
        for st in set_toks:
            if st.value.strip():
                static_items.append(st.value.strip())

    return body, var_tok, static_items, r_root, f_inner_cmd, f_read_files, True


def _subst_cmd_for_var(body: str, loop_var: str, item: str) -> tuple[str, bool]:
    """Substitute ONLY plain %<var>/%%<var> and pure quote-strip %~<var>/%%~<var> with item.

    Path/attribute/PATH-search modifiers (%~fi, %~nxi, %~$PATH:i, %~ff, etc.) are intentionally
    NOT substituted and instead set saw_unreplaced=True so callers refuse expanded_wrapper=True
    and record A-UNCHK.
    Returns (substituted_body, saw_unreplaced_var).
    """
    vchar = loop_var[-1]
    pat = re.compile(
        r"(?P<pct>%%?)(?P<tilde>~(?P<mods>(?:[fdpnxsatzFDPNXSATZ]+|\$[A-Za-z0-9_.-]+:)*))?"
        + re.escape(vchar)
    )
    env_span_re = _get_cmd_env_span_re()
    clean_item = item[1:-1] if len(item) >= 2 and item[0] == '"' and item[-1] == '"' else item
    rep_plain = _quote_for_shell(item, "cmd")
    rep_unquoted = _quote_for_shell(clean_item, "cmd")
    saw_unreplaced = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal saw_unreplaced
        # Avoid corrupting %ENVVAR% when a single-% plain FOR var happens to share its first letter
        if m.group("pct") == "%" and m.group("tilde") is None:
            if env_span_re.match(body, m.start()):
                return m.group(0)
        mods = m.group("mods")
        if mods:
            saw_unreplaced = True
            return m.group(0)
        if m.group("tilde") is not None:
            # Pure quote-stripping modifier (%~i / %%~i): strip outer quotes from item;
            # keep unquoted if already directly wrapped in "..." inside body.
            if m.start() > 0 and body[m.start() - 1] == '"':
                return clean_item
            return rep_unquoted
        return rep_plain

    sub_body = pat.sub(_repl, body)
    # Broad post-substitution residual check: ANY remaining %%?(?:~[A-Za-z0-9_$:]*)?<var>
    # (ignoring %ENVVAR% spans) means an unreplaced FOR variable reference remains.
    if not saw_unreplaced and _has_unreplaced_cmd_for_var(sub_body, loop_var):
        saw_unreplaced = True
    return sub_body, saw_unreplaced


def _has_unreplaced_cmd_for_var(text: str, loop_var: str, *, modifiers_only: bool = False) -> bool:
    """Return True if text contains any (or modifier-bearing) cmd FOR reference to loop_var."""
    if not text or not loop_var:
        return False
    vchar = loop_var[-1]
    if modifiers_only:
        pat = re.compile(r"%%?~[A-Za-z0-9_$:.-]+" + re.escape(vchar))
        return bool(pat.search(text))
    pat = re.compile(r"(?P<pct>%%?)(?P<tilde>~[A-Za-z0-9_$:.-]*)?" + re.escape(vchar))
    env_span_re = _get_cmd_env_span_re()
    for m in pat.finditer(text):
        if m.group("pct") == "%" and m.group("tilde") is None:
            if env_span_re.match(text, m.start()):
                continue
        return True
    return False


def _split_cmd_compact_switches(tokens: list[Token]) -> list[Token]:
    """Expand spaceless cmd switches like rd/s/q or /s/q into separate tokens."""
    global _CMD_MULTI_SWITCH_RE
    if not tokens:
        return tokens
    out: list[Token] = []
    for idx, tok in enumerate(tokens):
        if tok.quoted or not tok.value:
            out.append(tok)
            continue
        v = tok.value
        if idx == 0:
            # First token: e.g. rd/s/q, rmdir/s/q, del/f/s/q, cmd/c, format/q
            if (
                "/" in v
                and not v.startswith(("\\", ".", "/"))
                and ":" not in v
            ):
                parts = v.split("/")
                if parts[0] and all(p for p in parts[1:]):
                    out.append(Token(parts[0], parts[0], False, ""))
                    for sw in parts[1:]:
                        s = "/" + sw
                        out.append(Token(s, s, False, ""))
                    continue
            out.append(tok)
        else:
            if v.startswith("/") and v.count("/") >= 2:
                if _CMD_MULTI_SWITCH_RE is None:
                    _CMD_MULTI_SWITCH_RE = re.compile(r"^(?:/[A-Za-z0-9:+-]{1,12}){2,}$")
                if _CMD_MULTI_SWITCH_RE.match(v):
                    parts = [p for p in v.split("/") if p]
                    for sw in parts:
                        s = "/" + sw
                        out.append(Token(s, s, False, ""))
                    continue
            out.append(tok)
    return out


def tokenize_cmd(segment: str) -> tuple[list[Token], list[str]]:
    """Tokenize a single cmd.exe segment with ^ escapes, quotes, and spaceless switches."""
    s = segment.strip()
    # Strip outer grouping parens if balanced around whole segment
    while s.startswith("(") and s.endswith(")") and _find_matching_delim(s, 0, "(", ")", "cmd") == len(s) - 1:
        s = s[1:-1].strip()

    tokens: list[Token] = []
    redirs_in: list[str] = []
    n = len(s)
    i = 0

    while i < n:
        while i < n and s[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break

        # Strip leading @ echo suppression on first token
        if not tokens and s[i] == "@":
            i += 1
            continue

        # Input redirection: < or 0< (or [0-9]<)
        if s[i] == "<" or (s[i].isdigit() and i + 1 < n and s[i + 1] == "<"):
            if s[i].isdigit():
                i += 1
            i += 1
            while i < n and s[i] in (" ", "\t"):
                i += 1
            if i < n:
                t_val, next_i, _ = _read_cmd_token(s, i)
                if t_val:
                    redirs_in.append(t_val)
                i = next_i
            continue

        # Output redirection: >, >>, [0-9]>, [0-9]>>, >&[0-9], [0-9]>&[0-9]
        if s[i] == ">" or (s[i].isdigit() and i + 1 < n and s[i + 1] == ">"):
            if s[i].isdigit():
                i += 1
            i += 1
            if i < n and s[i] == ">":
                i += 1
            if i < n and s[i] == "&":
                i += 1
                while i < n and s[i].isdigit():
                    i += 1
                continue
            while i < n and s[i] in (" ", "\t"):
                i += 1
            if i < n:
                _, next_i, _ = _read_cmd_token(s, i)
                i = next_i
            continue

        # Handle spaceless switch directly followed by quoted path: rd/s/q"C:\Data" or /q"C:\Data"
        start = i
        val, next_i, quoted = _read_cmd_token(s, i)
        raw = s[start:next_i]
        if raw:
            tokens.append(Token(val, raw, quoted, '"' if quoted else ""))
        i = next_i

    return _split_cmd_compact_switches(tokens), redirs_in


def _read_cmd_token(s: str, start: int) -> tuple[str, int, bool]:
    n = len(s)
    i = start
    buf: list[str] = []

    if s[i] == '"':
        i += 1
        while i < n:
            ch = s[i]
            if ch == '"':
                i += 1
                break
            buf.append(ch)
            i += 1
        if i == n or s[i] in (" ", "\t", "<", ">"):
            return "".join(buf), i, True
        # Continue reading unquoted suffix if attached
        while i < n and s[i] not in (" ", "\t", "<", ">"):
            if s[i] == "^" and i + 1 < n:
                buf.append(s[i + 1])
                i += 2
                continue
            if s[i] == '"':
                i += 1
                continue
            buf.append(s[i])
            i += 1
        return "".join(buf), i, False

    in_dq = False
    while i < n:
        ch = s[i]
        if in_dq:
            if ch == '"':
                in_dq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue
        if ch in (" ", "\t", "<", ">"):
            break
        if ch == '"':
            # If we already accumulated a spaceless switch prefix like rd/s/q or /q, break before quote
            so_far = "".join(buf)
            if "/" in so_far and ":" not in so_far and not so_far.startswith(("\\", ".")):
                break
            in_dq = True
            i += 1
            continue
        if ch == "^" and i + 1 < n:
            buf.append(s[i + 1])
            i += 2
            continue
        buf.append(ch)
        i += 1
    return "".join(buf), i, False


def _split_posix_raw_segments(text: str) -> list[tuple[str, bool]]:
    """Split POSIX shell text into (raw_segment, has_pipe_in) pairs."""
    out: list[tuple[str, bool]] = []
    n = len(text)
    i = 0
    seg_start = 0
    in_sq = False
    in_dq = False
    pipe_in = False

    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "#" and (i == seg_start or text[i - 1].isspace()):
            raw_seg = text[seg_start:i].strip()
            if raw_seg:
                out.append((raw_seg, pipe_in))
                pipe_in = False
            nl = text.find("\n", i)
            if nl == -1:
                return out
            i = nl + 1
            seg_start = i
            continue
        if ch in (";", "\n", "\r"):
            raw_seg = text[seg_start:i].strip()
            if raw_seg:
                out.append((raw_seg, pipe_in))
            pipe_in = False
            i += 1
            seg_start = i
            continue
        if ch == "&":
            if i > seg_start and text[i - 1] == ">":
                i += 1
                continue
            is_and = i + 1 < n and text[i + 1] == "&"
            raw_seg = text[seg_start:i].strip()
            if raw_seg:
                out.append((raw_seg, pipe_in))
            pipe_in = False
            i += 2 if is_and else 1
            seg_start = i
            continue
        if ch == "|":
            is_or = i + 1 < n and text[i + 1] == "|"
            raw_seg = text[seg_start:i].strip()
            if raw_seg:
                out.append((raw_seg, pipe_in))
            pipe_in = not is_or
            i += 2 if is_or else 1
            seg_start = i
            continue
        i += 1

    tail = text[seg_start:].strip()
    if tail:
        out.append((tail, pipe_in))
    return out


def tokenize_posix(segment: str) -> tuple[list[Token], list[str]]:
    """Tokenize a single POSIX shell segment."""
    tokens: list[Token] = []
    redirs_in: list[str] = []
    n = len(segment)
    i = 0

    while i < n:
        while i < n and segment[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break

        if segment[i] == "<" or (segment[i].isdigit() and i + 1 < n and segment[i + 1] == "<"):
            if segment[i].isdigit():
                i += 1
            i += 1
            while i < n and segment[i] in (" ", "\t"):
                i += 1
            if i < n:
                t_val, next_i, _, _ = _read_posix_token(segment, i)
                if t_val:
                    redirs_in.append(t_val)
                i = next_i
            continue

        if segment[i] == ">" or (segment[i].isdigit() and i + 1 < n and segment[i + 1] == ">"):
            if segment[i].isdigit():
                i += 1
            i += 1
            if i < n and segment[i] == ">":
                i += 1
            if i < n and segment[i] == "&":
                i += 1
                while i < n and (segment[i].isdigit() or segment[i] == "-"):
                    i += 1
                continue
            while i < n and segment[i] in (" ", "\t"):
                i += 1
            if i < n:
                _, next_i, _, _ = _read_posix_token(segment, i)
                i = next_i
            continue

        start = i
        val, next_i, quoted, qchar = _read_posix_token(segment, i)
        raw = segment[start:next_i]
        if raw:
            tokens.append(Token(val, raw, quoted, qchar))
        i = next_i

    return tokens, redirs_in


def _read_posix_token(s: str, start: int) -> tuple[str, int, bool, str]:
    n = len(s)
    i = start
    buf: list[str] = []
    if s[i] in ("'", '"'):
        qc = s[i]
        q_start = i
        i += 1
        inner: list[str] = []
        while i < n:
            ch = s[i]
            if qc == "'":
                if ch == "'":
                    i += 1
                    break
                inner.append(ch)
                i += 1
            else:
                if ch == "\\" and i + 1 < n and s[i + 1] in ('"', "\\", "$", "`", "\n"):
                    if s[i + 1] != "\n":
                        inner.append(s[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    break
                inner.append(ch)
                i += 1
        if i == n or s[i] in (" ", "\t", "<", ">"):
            return "".join(inner), i, True, qc
        i = q_start

    in_sq = False
    in_dq = False
    while i < n:
        ch = s[i]
        if in_sq:
            if ch == "'":
                in_sq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n and s[i + 1] in ('"', "\\", "$", "`", "\n"):
                if s[i + 1] != "\n":
                    buf.append(s[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        if ch in (" ", "\t", "<", ">"):
            break
        if ch == "\\" and i + 1 < n:
            if s[i + 1] != "\n":
                buf.append(s[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        buf.append(ch)
        i += 1
    return "".join(buf), i, False, ""


def _is_ps_encoded_flag(raw_flag: str) -> bool:
    """Match PowerShell -EncodedCommand and unambiguous prefixes (-e, -ec, -en, -enc...),
    explicitly excluding -ExecutionPolicy/-ep/-ex and -EncodedArguments/-ea.
    """
    if not raw_flag or raw_flag[0] not in ("-", "/"):
        return False
    flag = raw_flag[1:].lower()
    if not flag:
        return False
    if flag in ("e", "ec"):
        return True
    if flag.startswith(("ep", "ex", "ea")):
        return False
    return len(flag) >= 2 and "encodedcommand".startswith(flag)


def _is_ps_command_flag(raw_flag: str) -> bool:
    if not raw_flag or raw_flag[0] not in ("-", "/"):
        return False
    flag = raw_flag[1:].lower()
    if not flag or flag.startswith("config"):
        return False
    return flag == "c" or (len(flag) >= 2 and "command".startswith(flag))


def _is_ps_file_flag(raw_flag: str) -> bool:
    if not raw_flag or raw_flag[0] not in ("-", "/"):
        return False
    flag = raw_flag[1:].lower()
    return flag == "f" or (len(flag) >= 2 and "file".startswith(flag))


def _decode_ps_encoded_command(b64_text: str) -> str | None:
    """Decode PowerShell Base64 UTF-16LE encoded command; return None on any error."""
    global _B64_CHARS_RE
    if not b64_text or not b64_text.strip():
        return None
    s = "".join(b64_text.split())
    if _B64_CHARS_RE is None:
        _B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=\s]+$")
    if not s or not _B64_CHARS_RE.match(s):
        return None
    if len(s) % 4 == 1:
        return None
    # PowerShell tolerates missing '=' padding in some invocations if base64 length % 4 in (2, 3)
    padded = s + ("=" * ((4 - len(s) % 4) % 4))
    import base64

    try:
        raw = base64.b64decode(padded, validate=True)
    except (ValueError, TypeError):
        return None
    if not raw or len(raw) % 2 != 0:
        return None
    try:
        decoded = raw.decode("utf-16-le", errors="strict")
    except UnicodeDecodeError:
        return None
    if not decoded.strip():
        return None
    return decoded


def _extract_first_str_literal(code: str, open_paren_pos: int, lang: str) -> tuple[str | None, bool]:
    """Extract first string literal argument inside call starting at '(' in Python or JS.

    Returns (literal_value, is_resolved).
    """
    n = len(code)
    i = open_paren_pos + 1
    while i < n and code[i] in (" ", "\t", "\r", "\n"):
        i += 1
    if i >= n:
        return None, False

    # Optional Python string prefix: r, u, R, U (reject f-string prefix!)
    is_raw = False
    if lang == "python":
        p_start = i
        while i < n and code[i] in ("r", "R", "u", "U", "b", "B", "f", "F"):
            i += 1
        prefix = code[p_start:i].lower()
        if "f" in prefix:
            return None, False
        if "r" in prefix:
            is_raw = True
        if i >= n or code[i] not in ("'", '"'):
            return None, False

    if lang == "node":
        if code[i] not in ("'", '"', "`"):
            return None, False

    q = code[i]
    triple = False
    if lang == "python" and q in ("'", '"') and code[i : i + 3] == q * 3:
        triple = True
        i += 3
    else:
        i += 1

    buf: list[str] = []
    closed = False
    while i < n:
        if triple:
            if code[i : i + 3] == q * 3:
                i += 3
                closed = True
                break
        else:
            if code[i] == q:
                i += 1
                closed = True
                break
        if lang == "node" and q == "`" and code[i] == "$" and i + 1 < n and code[i + 1] == "{":
            # Template string interpolation -> dynamic / unresolved
            return None, False
        if code[i] == "\\" and i + 1 < n:
            if is_raw:
                buf.append(code[i])
                buf.append(code[i + 1])
                i += 2
                continue
            nxt = code[i + 1]
            if nxt == "\\":
                buf.append("\\")
            elif nxt == "n":
                buf.append("\n")
            elif nxt == "t":
                buf.append("\t")
            elif nxt == "r":
                buf.append("\r")
            elif nxt in ("'", '"', "`"):
                buf.append(nxt)
            else:
                buf.append("\\")
                buf.append(nxt)
            i += 2
            continue
        buf.append(code[i])
        i += 1

    if not closed:
        return None, False

    # Ensure the argument is not concatenated with dynamic expressions (e.g. "C:\\" + x)
    while i < n and code[i] in (" ", "\t", "\r", "\n"):
        i += 1
    if i < n and code[i] not in (",", ")"):
        return None, False

    return "".join(buf), True


def _inspect_inline_python(
    code: str,
    after_cd: bool,
    cwd_override: str | None,
    plan: ExpandedPlan,
    source_seg: CommandSegment | None = None,
) -> bool:
    global _PY_DELETE_CALL_RE, _PY_PATHLIB_DEL_RE
    if _PY_DELETE_CALL_RE is None:
        _PY_DELETE_CALL_RE = re.compile(
            r"(?:shutil\s*\.\s*rmtree|\brmtree|os\s*\.\s*(?:remove|unlink|rmdir|removedirs))"
            r"\s*\(",
        )
    if _PY_PATHLIB_DEL_RE is None:
        _PY_PATHLIB_DEL_RE = re.compile(
            r"(?:pathlib\s*\.\s*)?Path\s*\(([^)]*)\)\s*\.\s*(?:unlink|rmdir)\s*\("
        )
    targets: list[str] = []
    unresolved = False
    found = False

    for m in _PY_DELETE_CALL_RE.finditer(code):
        found = True
        lit, ok = _extract_first_str_literal(code, m.end() - 1, "python")
        if ok and lit is not None:
            targets.append(lit)
        else:
            unresolved = True

    for m in _PY_PATHLIB_DEL_RE.finditer(code):
        found = True
        arg_text = m.group(1)
        lit, ok = _extract_first_str_literal("(" + arg_text + ")", 0, "python")
        if ok and lit is not None:
            targets.append(lit)
        else:
            unresolved = True

    if found:
        plan.inline_deletes.append(
            InlineDelete(targets, unresolved, after_cd, "ps", cwd_override, source_seg=source_seg)
        )
    return found


def _inspect_inline_node(
    code: str,
    after_cd: bool,
    cwd_override: str | None,
    plan: ExpandedPlan,
    source_seg: CommandSegment | None = None,
) -> bool:
    global _NODE_DELETE_CALL_RE
    if _NODE_DELETE_CALL_RE is None:
        _NODE_DELETE_CALL_RE = re.compile(
            r"(?:(?:require\s*\([^)]*\)(?:\s*\.\s*promises)?|fs|fsPromises|promises)\s*\.\s*"
            r"(?:rmSync|rm|rmdirSync|rmdir|unlinkSync|unlink)|"
            r"\b(?:rmSync|rmdirSync|unlinkSync|rimrafSync|rimraf))\s*\("
        )
    targets: list[str] = []
    unresolved = False
    found = False

    for m in _NODE_DELETE_CALL_RE.finditer(code):
        found = True
        lit, ok = _extract_first_str_literal(code, m.end() - 1, "node")
        if ok and lit is not None:
            targets.append(lit)
        else:
            unresolved = True

    if found:
        plan.inline_deletes.append(
            InlineDelete(targets, unresolved, after_cd, "ps", cwd_override, source_seg=source_seg)
        )
    return found


def _record_depth_exceeded(text: str, plan: ExpandedPlan) -> None:
    global _HIGH_RISK_DELETE_RE
    if _HIGH_RISK_DELETE_RE is None:
        _HIGH_RISK_DELETE_RE = re.compile(
            r"(?i)\b(?:remove-item|ri|rm|rmdir|rd|del|erase|rmtree|rmsync|rimraf|robocopy|"
            r"unlink|unlinksync|rmdirsync|removedirs)\b"
        )
    if _HIGH_RISK_DELETE_RE.search(text):
        plan.depth_exceeded_delete = True
    plan.uncheckable_notes.append("nested command expansion depth limit exceeded")


def _is_abs_cwd(p: str) -> bool:
    if not p:
        return False
    return _is_abs_drive(p) or winpath.is_unc(p)


def _combine_cwd(parent_cwd: str | None, child_cwd: str | None) -> str | None:
    """Resolve child_cwd relative to parent_cwd without discarding parent_cwd."""
    if child_cwd is None:
        return parent_cwd
    c = child_cwd.strip()
    if not c:
        return parent_cwd
    if (
        _is_abs_cwd(c)
        or winpath.has_unexpanded_vars(c)
        or winpath.is_drive_relative(c)
        or winpath.is_device_path(c)
    ):
        return c
    if parent_cwd:
        p = parent_cwd.strip()
        if p:
            if (
                winpath.has_unexpanded_vars(p)
                or winpath.is_drive_relative(p)
                or winpath.is_device_path(p)
            ):
                return p
            import ntpath

            return ntpath.join(p, c)
    return c


def _extract_cli_json_commands(
    raw_str: str,
    *,
    allow_raw_cmd: bool = True,
    remaining_depth: int = MAX_NEST_DEPTH,
    max_commands: int = MAX_CLI_COMMANDS,
) -> tuple[list[tuple[str, str | None]], str | None, bool]:
    """Extract ((cmd, item_cwd) pairs, json_top_cwd, saw_uncheckable) from an agy-fast CLI arg."""
    s = raw_str.strip()
    if not s:
        return [], None, False
    import json

    cur: object = s
    depth_used = 0
    while isinstance(cur, str):
        cs = cur.strip()
        if not cs:
            return [], None, False
        if depth_used >= remaining_depth:
            if depth_used == 0 and allow_raw_cmd:
                if len(cs.encode("utf-8", "replace")) > MAX_CLI_CMD_BYTES:
                    return [], None, True
                return [(cs, None)], None, False
            return [], None, True
        try:
            nxt = json.loads(cs)
        except ValueError:
            if depth_used == 0 and allow_raw_cmd:
                if len(cs.encode("utf-8", "replace")) > MAX_CLI_CMD_BYTES:
                    return [], None, True
                return [(cs, None)], None, False
            return [], None, True
        cur = nxt
        depth_used += 1
        if isinstance(cur, str) and allow_raw_cmd and depth_used == 1:
            # JSON string value like '"gc .env"' as single command unless it unwraps further
            inner_s = cur.strip()
            if not inner_s:
                return [], None, False
            if not (inner_s.startswith(("{", "[", '"'))):
                if len(inner_s.encode("utf-8", "replace")) > MAX_CLI_CMD_BYTES:
                    return [], None, True
                return [(inner_s, None)], None, False

    parsed = cur
    rem_after = max(remaining_depth - depth_used, 0)
    out: list[tuple[str, str | None]] = []
    saw_unchk = False

    def _append_cmd(cmd_str: str, item_cw: str | None) -> bool:
        nonlocal saw_unchk
        if len(out) >= max_commands:
            saw_unchk = True
            return False
        if len(cmd_str.encode("utf-8", "replace")) > MAX_CLI_CMD_BYTES:
            saw_unchk = True
            return True
        out.append((cmd_str, item_cw))
        return True

    if isinstance(parsed, list):
        for idx, item in enumerate(parsed, 1):
            if idx > max_commands:
                saw_unchk = True
                break
            if isinstance(item, str):
                if item.strip():
                    _append_cmd(item, None)
            elif isinstance(item, dict):
                c = item.get("command")
                if isinstance(c, str) and c.strip():
                    cw = item.get("cwd") or item.get("Cwd")
                    _append_cmd(c, cw.strip() if isinstance(cw, str) and cw.strip() else None)
                elif c is not None and not isinstance(c, bool):
                    saw_unchk = True
            elif item is not None and not isinstance(item, bool):
                saw_unchk = True
        return out, None, saw_unchk
    if isinstance(parsed, dict):
        base_cwd = parsed.get("cwd") or parsed.get("Cwd")
        base_cwd_s = base_cwd.strip() if isinstance(base_cwd, str) and base_cwd.strip() else None
        if "commands" in parsed:
            cmds_val = parsed["commands"]
            if isinstance(cmds_val, str):
                sub, sub_top, unchk = _extract_cli_json_commands(
                    cmds_val,
                    allow_raw_cmd=False,
                    remaining_depth=rem_after,
                    max_commands=max(max_commands - len(out), 0),
                )
                for c, cw in sub:
                    _append_cmd(c, _combine_cwd(sub_top, cw))
                if unchk:
                    saw_unchk = True
            elif isinstance(cmds_val, list):
                for idx, item in enumerate(cmds_val, 1):
                    if idx > max_commands:
                        saw_unchk = True
                        break
                    if isinstance(item, str):
                        if item.strip():
                            _append_cmd(item, None)
                    elif isinstance(item, dict):
                        c = item.get("command")
                        if isinstance(c, str) and c.strip():
                            cw = item.get("cwd") or item.get("Cwd")
                            item_cw = cw.strip() if isinstance(cw, str) and cw.strip() else None
                            _append_cmd(c, item_cw)
                        elif c is not None and not isinstance(c, bool):
                            saw_unchk = True
                    elif item is not None and not isinstance(item, bool):
                        saw_unchk = True
            elif cmds_val is not None and not isinstance(cmds_val, bool):
                saw_unchk = True
        if "verify" in parsed:
            v = parsed["verify"]
            if isinstance(v, str) and v.strip():
                _append_cmd(v, None)
            elif isinstance(v, dict):
                c = v.get("command")
                if isinstance(c, str) and c.strip():
                    cw = v.get("cwd") or v.get("Cwd")
                    item_cw = cw.strip() if isinstance(cw, str) and cw.strip() else None
                    _append_cmd(c, item_cw)
                elif c is not None and not isinstance(c, bool):
                    saw_unchk = True
            elif v is not None and not isinstance(v, bool):
                saw_unchk = True
        if "command" in parsed and isinstance(parsed["command"], str) and parsed["command"].strip():
            _append_cmd(parsed["command"], None)
        return out, base_cwd_s, saw_unchk
    return [], None, True


def _try_expand_agy_fast_cli(
    seg: CommandSegment,
    depth: int,
    plan: ExpandedPlan,
) -> bool:
    """Detect and expand `node ...mcp-server.mjs --cli check|checks|run_checks|edit|apply_edits ...`."""
    tokens = seg.tokens
    parent_cwd = seg.cwd_override
    cli_idx = -1
    has_mcp_script = False
    for idx, tok in enumerate(tokens[1:], 1):
        low = tok.value.lower().replace("/", "\\")
        if low.endswith("mcp-server.mjs"):
            has_mcp_script = True
        if tok.value == "--cli":
            cli_idx = idx
            break
    if not has_mcp_script or cli_idx == -1 or cli_idx + 1 >= len(tokens):
        return False

    subcmd = tokens[cli_idx + 1].value.strip().lower()
    is_check = subcmd in ("check", "checks", "run_checks")
    is_edit = subcmd in ("edit", "apply_edits")
    if not (is_check or is_edit):
        return False

    rem_json_depth = max(MAX_NEST_DEPTH - depth, 0)
    rest = tokens[cli_idx + 2 :]
    cli_cwd: str | None = None
    json_top_cwd: str | None = None
    extracted: list[tuple[str, str | None]] = []
    saw_json = False
    saw_from_file = False
    saw_stdin = False
    saw_help = False
    saw_uncheckable = False
    has_positionals = False
    has_dynamic_or_unknown = any(is_dynamic_token(t, seg.shell) for t in tokens[1:])

    def _remaining_cmd_budget() -> int:
        return max(MAX_CLI_COMMANDS - plan.cli_cmd_count - len(extracted), 0)

    def _add_extracted(items: list[tuple[str, str | None]]) -> None:
        nonlocal saw_uncheckable
        for c, cw in items:
            if plan.cli_cmd_count + len(extracted) >= MAX_CLI_COMMANDS:
                saw_uncheckable = True
                break
            if len(c.encode("utf-8", "replace")) > MAX_CLI_CMD_BYTES:
                saw_uncheckable = True
                continue
            extracted.append((c, cw))

    i = 0
    positional_only = False
    while i < len(rest):
        tv = rest[i].value
        tl = tv.lower()
        if not positional_only and tv == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and tv.startswith("-"):
            if tl in ("--help", "-h"):
                saw_help = True
                i += 1
                continue
            if tl in ("--cwd", "-c") and i + 1 < len(rest):
                val = rest[i + 1].value.strip()
                if val:
                    cli_cwd = val
                i += 2
                continue
            if tl.startswith("--cwd="):
                val = tv.split("=", 1)[1].strip()
                if val:
                    cli_cwd = val
                i += 1
                continue
            if tl == "--stdin":
                saw_stdin = True
                i += 1
                continue
            if tl in ("--from-file", "--file") or tl.startswith(("--from-file=", "--file=")):
                saw_from_file = True
                i += 2 if "=" not in tl and i + 1 < len(rest) else 1
                continue
            if tl == "--verify":
                if i + 1 < len(rest):
                    vval = rest[i + 1].value.strip()
                    if vval:
                        if vval.startswith("{"):
                            items, _, unchk = _extract_cli_json_commands(
                                vval,
                                allow_raw_cmd=True,
                                remaining_depth=rem_json_depth,
                                max_commands=_remaining_cmd_budget(),
                            )
                            _add_extracted(items)
                            if unchk:
                                saw_uncheckable = True
                        else:
                            _add_extracted([(vval, None)])
                    i += 2
                    continue
            if tl.startswith("--verify="):
                vval = tv.split("=", 1)[1].strip()
                if vval:
                    if vval.startswith("{"):
                        items, _, unchk = _extract_cli_json_commands(
                            vval,
                            allow_raw_cmd=True,
                            remaining_depth=rem_json_depth,
                            max_commands=_remaining_cmd_budget(),
                        )
                        _add_extracted(items)
                        if unchk:
                            saw_uncheckable = True
                    else:
                        _add_extracted([(vval, None)])
                i += 1
                continue
            if tl in ("--json", "--input", "--args", "--commands", "--command", "--cmd"):
                if i + 1 < len(rest):
                    allow_raw = tl in ("--command", "--cmd")
                    if tl in ("--json", "--input", "--args"):
                        saw_json = True
                    items, j_cwd, unchk = _extract_cli_json_commands(
                        rest[i + 1].value,
                        allow_raw_cmd=allow_raw,
                        remaining_depth=rem_json_depth,
                        max_commands=_remaining_cmd_budget(),
                    )
                    if j_cwd:
                        json_top_cwd = j_cwd
                    _add_extracted(items)
                    if unchk:
                        saw_uncheckable = True
                    i += 2
                    continue
            if any(
                tl.startswith(p)
                for p in ("--json=", "--input=", "--args=", "--commands=", "--command=", "--cmd=")
            ):
                val = tv.split("=", 1)[1]
                allow_raw = tl.startswith(("--command=", "--cmd="))
                if tl.startswith(("--json=", "--input=", "--args=")):
                    saw_json = True
                items, j_cwd, unchk = _extract_cli_json_commands(
                    val,
                    allow_raw_cmd=allow_raw,
                    remaining_depth=rem_json_depth,
                    max_commands=_remaining_cmd_budget(),
                )
                if j_cwd:
                    json_top_cwd = j_cwd
                _add_extracted(items)
                if unchk:
                    saw_uncheckable = True
                i += 1
                continue
            if tl in (
                "--timeout",
                "--max-output",
                "--format",
                "--max-chars",
                "--output-mode",
                "--concurrency",
                "--verify-timeout",
                "--max-verify-chars",
            ):
                i += 2 if i + 1 < len(rest) else 1
                continue
            if tl in _AGY_FAST_CLI_BOOL_FLAGS:
                i += 1
                continue
            has_dynamic_or_unknown = True
            i += 1
            continue

        if is_check:
            has_positionals = True
            items, j_cwd, unchk = _extract_cli_json_commands(
                tv,
                allow_raw_cmd=True,
                remaining_depth=rem_json_depth,
                max_commands=_remaining_cmd_budget(),
            )
            if j_cwd:
                json_top_cwd = j_cwd
            _add_extracted(items)
            if unchk:
                saw_uncheckable = True
        i += 1

    if (
        saw_help
        and not extracted
        and not saw_from_file
        and not saw_stdin
        and not saw_uncheckable
        and not seg.has_splat
        and not has_dynamic_or_unknown
    ):
        seg.expanded_wrapper = True
        return True

    had_uncheckable = bool(saw_from_file or saw_stdin or saw_uncheckable or seg.has_splat)
    if saw_from_file:
        plan.uncheckable_notes.append("agy-fast CLI reads executable payload from external file")
    if saw_stdin:
        plan.uncheckable_notes.append("agy-fast CLI reads executable payload from stdin")
    if (
        (seg.has_pipe_in or bool(seg.redirs_in))
        and not saw_json
        and not saw_from_file
        and not saw_stdin
        and (is_edit or not has_positionals)
    ):
        had_uncheckable = True
        plan.uncheckable_notes.append("agy-fast CLI reads executable payload from implicit stdin")
    if saw_uncheckable:
        plan.uncheckable_notes.append("agy-fast CLI contains uninspectable or oversized command batch")

    # Priority matching mcp-server.mjs: CLI --cwd overrides JSON top-level cwd;
    # relative top/item cwds resolve hierarchically against their parent cwd.
    raw_top = cli_cwd if cli_cwd is not None else json_top_cwd
    top_cwd = _combine_cwd(parent_cwd, raw_top)
    plan.cli_cmd_count += len(extracted)

    hit_depth = False
    for cmd_text, item_cwd in extracted:
        eff_cwd = _combine_cwd(top_cwd, item_cwd)
        child_after_cd = False if (eff_cwd and _is_abs_cwd(eff_cwd)) else seg.after_cd
        if depth >= MAX_NEST_DEPTH:
            hit_depth = True
            _record_depth_exceeded(cmd_text, plan)
            continue
        # agy-fast commands may run under PowerShell or cmd -> expand under BOTH lexers
        _expand_into(cmd_text, "ps", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        _expand_into(cmd_text, "cmd", depth + 1, eff_cwd, plan, after_cd=child_after_cd)

    if not had_uncheckable and not hit_depth and not has_dynamic_or_unknown:
        seg.expanded_wrapper = True

    return True


def _strip_outer_quotes(s: str) -> str:
    t = s.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'"):
        return t[1:-1]
    return t


def _collapse_static_ps_concat(text: str) -> str:
    """Collapse simple PowerShell string literal concatenations like ('Rem' + 'ove-Item')."""
    s = text.strip()
    while s.startswith("(") and s.endswith(")") and _find_matching_delim(s, 0, "(", ")", "ps") == len(s) - 1:
        s = s[1:-1].strip()
    if "+" not in s:
        return text
    # Split on unquoted '+'
    parts: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_sq:
            cur.append(ch)
            if ch in PS_SINGLE_QUOTES:
                if i + 1 < n and s[i + 1] in PS_SINGLE_QUOTES:
                    cur.append(s[i + 1])
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                cur.append(ch)
                cur.append(s[i + 1])
                i += 2
                continue
            cur.append(ch)
            if ch in PS_DOUBLE_QUOTES:
                if i + 1 < n and s[i + 1] in PS_DOUBLE_QUOTES:
                    cur.append(s[i + 1])
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue
        if ch in PS_SINGLE_QUOTES:
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch in PS_DOUBLE_QUOTES:
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch == "+":
            parts.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur).strip())
    if len(parts) < 2:
        return text
    out: list[str] = []
    for p in parts:
        if len(p) >= 2 and (
            (p[0] in PS_SINGLE_QUOTES and p[-1] in PS_SINGLE_QUOTES)
            or (p[0] in PS_DOUBLE_QUOTES and p[-1] in PS_DOUBLE_QUOTES)
        ):
            val, _, _, _ = _read_ps_token(p, 0)
            out.append(val)
        else:
            return text
    return "".join(out)


def _quote_for_shell(val: str, target_shell: str) -> str:
    if not val:
        return '""'
    if any(ch in val for ch in (" ", "\t", "&", "|", ";")):
        if target_shell == "cmd":
            return '"' + val.replace('"', '""') + '"'
        return '"' + val.replace('"', '`"') + '"'
    return val


def _match_ps_wd_flag(raw_flag: str) -> tuple[bool, str | None]:
    """Match PowerShell -WorkingDirectory / -wd flag (optional :value)."""
    if not raw_flag or raw_flag[0] not in ("-", "/"):
        return False, None
    name, sep, val = raw_flag[1:].partition(":")
    nl = name.lower()
    if nl == "wd" or (len(nl) >= 2 and nl.startswith("wo") and "workingdirectory".startswith(nl)):
        return True, (val if sep else None)
    return False, None


def _expand_wrapper_segment(
    seg: CommandSegment,
    depth: int,
    plan: ExpandedPlan,
) -> None:
    if not seg.tokens:
        return
    cmd = normalize_cmd_name(seg.tokens[0].value)
    args = seg.tokens[1:]

    # 0. cmd IF / FOR control-flow branches and cmd/bare CALL wrapper
    if seg.shell == "cmd" and cmd == "if":
        branches, ok = _parse_cmd_if_branches(seg.raw)
        if not ok:
            plan.uncheckable_notes.append("cmd IF control-flow statement could not be reliably parsed")
            return
        hit_limit = False
        for branch in branches:
            if depth >= MAX_NEST_DEPTH:
                hit_limit = True
                _record_depth_exceeded(branch, plan)
            else:
                _expand_into(branch, "cmd", depth + 1, seg.cwd_override, plan, after_cd=seg.after_cd)
        if not hit_limit:
            seg.expanded_wrapper = True
        return

    if seg.shell == "cmd" and cmd == "for":
        body, loop_var, static_items, r_root, f_inner_cmd, f_read_files, ok = _parse_cmd_for_body(seg.raw)
        if not ok or not body:
            plan.uncheckable_notes.append("cmd FOR control-flow statement could not be reliably parsed")
            return
        hit_limit = False
        has_unreplaced_var = False
        eff_cwd = _combine_cwd(seg.cwd_override, r_root) if r_root else seg.cwd_override
        child_after_cd = False if (r_root and _is_abs_cwd(r_root)) else seg.after_cd
        if f_read_files:
            remaining_f = max(MAX_FOR_STATIC_ITEMS - plan.for_item_count, 0)
            if len(f_read_files) > remaining_f:
                hit_limit = True
                plan.uncheckable_notes.append("cmd FOR /F file list exceeds inspectable item limit")
                f_files_to_scan = f_read_files[:remaining_f]
            else:
                f_files_to_scan = f_read_files
            plan.for_item_count += len(f_files_to_scan)
            seg.redirs_in.extend(f_files_to_scan)
        if f_inner_cmd:
            if depth >= MAX_NEST_DEPTH:
                hit_limit = True
                _record_depth_exceeded(f_inner_cmd, plan)
            else:
                _expand_into(f_inner_cmd, "cmd", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        if depth >= MAX_NEST_DEPTH:
            hit_limit = True
            _record_depth_exceeded(body, plan)
        else:
            if loop_var and static_items:
                remaining = max(MAX_FOR_STATIC_ITEMS - plan.for_item_count, 0)
                if len(static_items) > remaining:
                    hit_limit = True
                    plan.uncheckable_notes.append(
                        "cmd FOR static list exceeds inspectable item limit"
                    )
                    items_to_scan = static_items[:remaining]
                else:
                    items_to_scan = static_items
                plan.for_item_count += len(items_to_scan)
                expanded_any_sub = False
                for item in items_to_scan:
                    sub_body, saw_unreplaced = _subst_cmd_for_var(body, loop_var, item)
                    if saw_unreplaced:
                        has_unreplaced_var = True
                    if sub_body != body:
                        expanded_any_sub = True
                        _expand_into(sub_body, "cmd", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
                if not expanded_any_sub or has_unreplaced_var:
                    _expand_into(body, "cmd", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
                if has_unreplaced_var:
                    plan.uncheckable_notes.append(
                        "cmd FOR loop contains unreplaced variable modifier reference"
                    )
            else:
                # Non-static FOR (/F or /L or empty set): check for modified FOR vars and expand raw body
                if loop_var and _has_unreplaced_cmd_for_var(body, loop_var, modifiers_only=True):
                    has_unreplaced_var = True
                    plan.uncheckable_notes.append(
                        "cmd FOR loop contains unreplaced variable modifier reference"
                    )
                elif loop_var and _has_unreplaced_cmd_for_var(body, loop_var):
                    # Unsubstituted dynamic FOR variable (e.g. for /f %i in (.env) do type %i):
                    # do NOT mark expanded_wrapper=True so tripwire still inspects the FOR segment.
                    hit_limit = True
                _expand_into(body, "cmd", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        if not hit_limit and not has_unreplaced_var:
            seg.expanded_wrapper = True
        return

    if cmd == "call" and seg.shell in ("cmd", "ps") and not seg.tokens[0].quoted:
        inner, call_count, exceeded_chain = strip_leading_cmd_call(seg.raw, seg.shell)
        if exceeded_chain:
            _record_depth_exceeded(inner, plan)
            return
        if call_count == 0:
            # Fallback when leading redirections preceded `call` (e.g. `>out.txt call type .env`)
            rem_toks = list(args)
            c_idx = 0
            while rem_toks and not rem_toks[0].quoted and normalize_cmd_name(rem_toks[0].value) == "call":
                c_idx += 1
                if c_idx >= _MAX_CHAINED_CALLS:
                    _record_depth_exceeded(" ".join(t.raw for t in rem_toks), plan)
                    return
                rem_toks = rem_toks[1:]
            inner = " ".join(t.raw for t in rem_toks).strip()
        if not inner or inner.startswith(":"):
            return
        if depth >= MAX_NEST_DEPTH:
            _record_depth_exceeded(inner, plan)
            return
        dynamic_payload = any(is_dynamic_token(t, seg.shell) for t in args)
        if not seg.has_splat and not dynamic_payload:
            seg.expanded_wrapper = True
        _expand_into(
            inner,
            seg.shell,
            depth + 1,
            seg.cwd_override,
            plan,
            after_cd=seg.after_cd,
            pipe_in=seg.has_pipe_in,
            initial_prev_raw=seg.prev_raw,
            initial_pipe_prev_raws=seg.pipe_prev_raws,
        )
        return

    # 1. cmd /c, cmd /k, or cmd /r
    if cmd == "cmd":
        has_dynamic_or_unknown_prefix = False
        for idx, tok in enumerate(args):
            tl = tok.value.lower()
            if tl in ("/c", "/k", "/r"):
                rem = args[idx + 1 :]
                if not rem:
                    return
                dynamic_payload = any(is_dynamic_token(t, seg.shell) for t in rem)
                if len(rem) == 1:
                    inner = rem[0].value
                else:
                    m = re.search(r"(?i)(?:^|[\s/]|cmd(?:\.exe)?)/[ckr](?:\s+|$)", seg.raw)
                    if m:
                        inner = _strip_outer_quotes(seg.raw[m.end() :])
                    else:
                        inner = " ".join(t.raw for t in rem)
                if inner.strip():
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner, plan)
                    else:
                        if not seg.has_splat and not has_dynamic_or_unknown_prefix and not dynamic_payload:
                            seg.expanded_wrapper = True
                        _expand_into(
                            inner,
                            "cmd",
                            depth + 1,
                            seg.cwd_override,
                            plan,
                            after_cd=seg.after_cd,
                            pipe_in=seg.has_pipe_in,
                            initial_prev_raw=seg.prev_raw,
                            initial_pipe_prev_raws=seg.pipe_prev_raws,
                        )
                return
            if is_dynamic_token(tok, seg.shell) or not _is_known_cmd_prefix_switch(tok.value):
                has_dynamic_or_unknown_prefix = True
        return

    # 2. powershell / pwsh
    if cmd in ("powershell", "pwsh"):
        i = 0
        saw_file = False
        has_dynamic_or_unknown_prefix = False
        wd_override: str | None = None
        while i < len(args):
            tv = args[i].value
            tl = tv.lower()
            is_wd, inline_wd = _match_ps_wd_flag(tv)
            if is_wd:
                if inline_wd is not None:
                    if is_dynamic_token(args[i], seg.shell):
                        has_dynamic_or_unknown_prefix = True
                    wd_override = inline_wd.strip() or wd_override
                    i += 1
                elif i + 1 < len(args):
                    if is_dynamic_token(args[i + 1], seg.shell):
                        has_dynamic_or_unknown_prefix = True
                    wd_override = args[i + 1].value.strip() or wd_override
                    i += 2
                else:
                    has_dynamic_or_unknown_prefix = True
                    i += 1
                continue

            eff_cwd = _combine_cwd(seg.cwd_override, wd_override)
            child_after_cd = False if (wd_override and _is_abs_cwd(wd_override)) else seg.after_cd

            if _is_ps_encoded_flag(tv):
                if i + 1 >= len(args):
                    plan.uncheckable_notes.append("encoded PowerShell command missing payload")
                    return
                dynamic_payload = any(is_dynamic_token(t, seg.shell) for t in args[i + 1 :])
                decoded = _decode_ps_encoded_command(args[i + 1].value)
                if decoded is None:
                    plan.uncheckable_notes.append("encoded PowerShell command failed Base64/UTF-16LE decode")
                    return
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(decoded, plan)
                else:
                    if not seg.has_splat and not has_dynamic_or_unknown_prefix and not dynamic_payload:
                        seg.expanded_wrapper = True
                    _expand_into(decoded, "ps", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
                return

            if _is_ps_command_flag(tv):
                rem = args[i + 1 :]
                if not rem:
                    return
                if len(rem) == 1 and rem[0].value == "-":
                    plan.uncheckable_notes.append("PowerShell -Command reads executable script from stdin")
                    return
                inner = rem[0].value if len(rem) == 1 else " ".join(t.raw for t in rem)
                inner_s = inner.strip()
                if inner_s:
                    if len(rem) == 1 and not rem[0].quoted and inner_s.startswith("$") and _get_ps_pure_var_re().match(inner_s):
                        plan.uncheckable_notes.append("PowerShell -Command variable payload cannot be inspected")
                        return
                    dynamic_payload = any(is_dynamic_token(t, seg.shell) for t in rem)
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner_s, plan)
                    else:
                        if not seg.has_splat and not has_dynamic_or_unknown_prefix and not dynamic_payload:
                            seg.expanded_wrapper = True
                        _expand_into(inner_s, "ps", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
                return

            if _is_ps_file_flag(tv):
                saw_file = True
                if i + 1 < len(args) and is_dynamic_token(args[i + 1], seg.shell):
                    has_dynamic_or_unknown_prefix = True
                i += 2
                continue

            if tv.startswith(("-", "/")):
                flag_name, colon_sep, _ = tl[1:].partition(":")
                if _is_known_pwsh_val_flag(flag_name):
                    if colon_sep:
                        if is_dynamic_token(args[i], seg.shell):
                            has_dynamic_or_unknown_prefix = True
                        i += 1
                    elif i + 1 < len(args):
                        if is_dynamic_token(args[i + 1], seg.shell):
                            has_dynamic_or_unknown_prefix = True
                        i += 2
                    else:
                        has_dynamic_or_unknown_prefix = True
                        i += 1
                    continue
                if _is_known_pwsh_bool_flag(flag_name):
                    if colon_sep and is_dynamic_token(args[i], seg.shell):
                        has_dynamic_or_unknown_prefix = True
                    i += 1
                    continue
                has_dynamic_or_unknown_prefix = True
                i += 1
                continue

            if is_dynamic_token(args[i], seg.shell):
                has_dynamic_or_unknown_prefix = True

            # Positional script argument when -File not given
            if not saw_file:
                rem = args[i:]
                if len(rem) == 1 and rem[0].value.lower().endswith(".ps1"):
                    return
                inner = rem[0].value if len(rem) == 1 else " ".join(t.raw for t in rem)
                inner_s = inner.strip()
                if inner_s:
                    if len(rem) == 1 and not rem[0].quoted and inner_s.startswith("$") and _get_ps_pure_var_re().match(inner_s):
                        plan.uncheckable_notes.append("PowerShell variable payload cannot be inspected")
                        return
                    dynamic_payload = any(is_dynamic_token(t, seg.shell) for t in rem)
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner_s, plan)
                    else:
                        if not seg.has_splat and not has_dynamic_or_unknown_prefix and not dynamic_payload:
                            seg.expanded_wrapper = True
                        _expand_into(inner_s, "ps", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
            return

        if not saw_file and (seg.has_pipe_in or bool(seg.redirs_in)):
            plan.uncheckable_notes.append("PowerShell reads executable commands from piped stdin")
        return

    # 3. bash / sh / dash / zsh / git-bash / wsl
    if cmd in ("bash", "sh", "dash", "zsh", "git-bash"):
        i = 0
        has_dynamic_or_unknown_prefix = False
        while i < len(args):
            tok = args[i]
            tv = tok.value
            tl = tv.lower()
            if tv == "--":
                break
            if tv.startswith("-") and not tv.startswith("--") and len(tv) > 1 and "c" in tv[1:]:
                if not all(ch in _POSIX_SHELL_SHORT_FLAGS for ch in tv[1:]):
                    has_dynamic_or_unknown_prefix = True
                if i + 1 < len(args):
                    inner_tok = args[i + 1]
                    inner = inner_tok.value
                    has_extra_args = (i + 2) < len(args)
                    dynamic_payload = any(is_dynamic_token(t, seg.shell) for t in args[i + 1 :])
                    if inner.strip():
                        if depth >= MAX_NEST_DEPTH:
                            _record_depth_exceeded(inner, plan)
                        else:
                            if (
                                not seg.has_splat
                                and not has_dynamic_or_unknown_prefix
                                and not dynamic_payload
                                and not has_extra_args
                            ):
                                seg.expanded_wrapper = True
                            _expand_into(
                                inner, "posix", depth + 1, seg.cwd_override, plan, after_cd=seg.after_cd
                            )
                return
            if is_dynamic_token(tok, seg.shell):
                has_dynamic_or_unknown_prefix = True
                i += 1
                continue
            if tv in ("-o", "+o"):
                if i + 1 >= len(args) or is_dynamic_token(args[i + 1], seg.shell):
                    has_dynamic_or_unknown_prefix = True
                    i += 1
                else:
                    i += 2
                continue
            if tv.startswith("--"):
                head, eq_sep, _ = tl.partition("=")
                if head in _POSIX_SHELL_LONG_VAL_FLAGS:
                    if eq_sep:
                        i += 1
                    elif i + 1 < len(args):
                        if is_dynamic_token(args[i + 1], seg.shell):
                            has_dynamic_or_unknown_prefix = True
                        i += 2
                    else:
                        has_dynamic_or_unknown_prefix = True
                        i += 1
                    continue
                if tl not in _POSIX_SHELL_LONG_BOOL_FLAGS:
                    has_dynamic_or_unknown_prefix = True
                i += 1
                continue
            if tv.startswith(("-", "+")) and len(tv) > 1:
                if not all(ch in _POSIX_SHELL_SHORT_FLAGS for ch in tv[1:]):
                    has_dynamic_or_unknown_prefix = True
                i += 1
                continue
            has_dynamic_or_unknown_prefix = True
            i += 1
        return

    if cmd == "wsl":
        i = 0
        wd_override = None
        has_dynamic_or_unknown_prefix = False
        while i < len(args):
            tok = args[i]
            tv = tok.value
            tl = tv.lower()
            if tv == "--":
                i += 1
                break
            if tl == "--cd" and i + 1 < len(args):
                if is_dynamic_token(args[i + 1], seg.shell):
                    has_dynamic_or_unknown_prefix = True
                wd_override = args[i + 1].value.strip() or wd_override
                i += 2
                continue
            if tl.startswith("--cd="):
                if is_dynamic_token(tok, seg.shell):
                    has_dynamic_or_unknown_prefix = True
                wd_override = tv.split("=", 1)[1].strip() or wd_override
                i += 1
                continue
            if tl in _WSL_VAL_FLAGS:
                if i + 1 >= len(args):
                    has_dynamic_or_unknown_prefix = True
                    i += 1
                else:
                    if is_dynamic_token(args[i + 1], seg.shell):
                        has_dynamic_or_unknown_prefix = True
                    i += 2
                continue
            if "=" in tl and tl.split("=", 1)[0] in _WSL_VAL_FLAGS:
                if is_dynamic_token(tok, seg.shell):
                    has_dynamic_or_unknown_prefix = True
                i += 1
                continue
            if tl in ("-e", "--exec"):
                i += 1
                break
            if tl in _WSL_BOOL_FLAGS:
                i += 1
                continue
            if tv.startswith("-"):
                has_dynamic_or_unknown_prefix = True
                i += 1
                continue
            break
        rem = args[i:]
        if rem:
            inner = " ".join(t.raw for t in rem)
            eff_cwd = _combine_cwd(seg.cwd_override, wd_override)
            child_after_cd = False if (wd_override and _is_abs_cwd(wd_override)) else seg.after_cd
            dynamic_payload = any(is_dynamic_token(t, seg.shell) for t in rem)
            if depth >= MAX_NEST_DEPTH:
                _record_depth_exceeded(inner, plan)
            else:
                if not seg.has_splat and not has_dynamic_or_unknown_prefix and not dynamic_payload:
                    seg.expanded_wrapper = True
                _expand_into(inner, "posix", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        return

    # 4. Invoke-Expression / iex (PowerShell)
    if cmd in ("invoke-expression", "iex") and seg.shell == "ps":
        expr_toks: list[Token] = []
        has_unknown_or_dynamic_flag = False
        i = 0
        while i < len(args):
            tok = args[i]
            tl = tok.value.lower()
            if not tok.quoted and tl.startswith("-"):
                name_part, colon_sep, _ = tl[1:].partition(":")
                flag_key = "-" + name_part
                if flag_key == "-c" or (len(flag_key) >= 3 and "-command".startswith(flag_key)):
                    if colon_sep:
                        val_tok = split_ps_colon_value(tok)
                        if val_tok is not None:
                            expr_toks.append(val_tok)
                        else:
                            has_unknown_or_dynamic_flag = True
                    i += 1
                    continue
                if flag_key in _IEX_COMMON_VAL_FLAGS:
                    if colon_sep:
                        if is_dynamic_token(tok, "ps"):
                            has_unknown_or_dynamic_flag = True
                        i += 1
                    elif i + 1 < len(args):
                        if is_dynamic_token(args[i + 1], "ps"):
                            has_unknown_or_dynamic_flag = True
                        i += 2
                    else:
                        has_unknown_or_dynamic_flag = True
                        i += 1
                    continue
                if flag_key in _IEX_COMMON_BOOL_FLAGS:
                    i += 1
                    continue
                has_unknown_or_dynamic_flag = True
                i += 1
                continue
            expr_toks.append(tok)
            i += 1
        if not expr_toks:
            if seg.has_pipe_in or seg.redirs_in:
                plan.uncheckable_notes.append("Invoke-Expression piped payload cannot be statically inspected")
            return
        expr_parts = [t.value for t in expr_toks]
        raw_joined = " ".join(expr_parts).strip()
        inner = _collapse_static_ps_concat(raw_joined)
        if len(expr_toks) == 1 and not expr_toks[0].quoted and inner.startswith("$") and _get_ps_pure_var_re().match(inner):
            plan.uncheckable_notes.append("Invoke-Expression variable payload cannot be statically inspected")
            return
        has_dq_dynamic = any(
            (t.quote_char == '"' and ("$" in t.raw or "`" in t.raw))
            or (not t.quoted and ('"' in t.raw and ("$" in t.raw or "`" in t.raw)))
            for t in expr_toks
        )
        is_dynamic_expr = (
            has_dq_dynamic
            or ((inner == raw_joined) and any(is_dynamic_token(t, "ps") for t in expr_toks))
            or ((inner != raw_joined) and ("$" in inner or "`" in inner))
        )
        if inner:
            if depth >= MAX_NEST_DEPTH:
                _record_depth_exceeded(inner, plan)
            else:
                if not seg.has_splat and not has_unknown_or_dynamic_flag and not is_dynamic_expr:
                    seg.expanded_wrapper = True
                _expand_into(inner, "ps", depth + 1, seg.cwd_override, plan, after_cd=seg.after_cd)
        return

    # 5. Start-Process / saps / start
    if cmd in ("start-process", "saps", "start"):
        if seg.shell == "ps":
            fp = ""
            arg_vals: list[str] = []
            wd_override = None
            has_dynamic_or_unknown = False
            i = 0
            while i < len(args):
                tok = args[i]
                tv = tok.value
                tl = tv.lower()
                if not tok.quoted and tl.startswith("-"):
                    name_part, colon_sep, _ = tl[1:].partition(":")
                    flag_key = "-" + name_part
                    if flag_key == "-fp" or (len(flag_key) >= 3 and "-filepath".startswith(flag_key)):
                        if colon_sep:
                            val_tok = split_ps_colon_value(tok)
                            if val_tok is not None:
                                expanded_fp = expand_ps_target_tokens(val_tok)
                                if expanded_fp:
                                    if any(is_dynamic_token(sub_t, "ps") for sub_t in expanded_fp):
                                        has_dynamic_or_unknown = True
                                    fp = expanded_fp[0].value
                            i += 1
                            continue
                        if i + 1 < len(args):
                            expanded_fp = expand_ps_target_tokens(args[i + 1])
                            if any(is_dynamic_token(sub_t, "ps") for sub_t in expanded_fp):
                                has_dynamic_or_unknown = True
                            fp = expanded_fp[0].value if expanded_fp else args[i + 1].value
                            i += 2
                            continue
                    if flag_key in ("-args", "-arg") or (
                        len(flag_key) >= 4 and "-argumentlist".startswith(flag_key)
                    ):
                        if colon_sep:
                            val_tok = split_ps_colon_value(tok)
                            if val_tok is not None:
                                for sub_t in expand_ps_target_tokens(val_tok):
                                    if is_dynamic_token(sub_t, "ps"):
                                        has_dynamic_or_unknown = True
                                    arg_vals.append(sub_t.value)
                            i += 1
                            expect_next = val_tok is not None and (not val_tok.quoted) and val_tok.raw.rstrip().endswith(",")
                            if not expect_next:
                                continue
                        else:
                            i += 1
                            expect_next = False
                        while i < len(args):
                            cur_tok = args[i]
                            cur_flag = cur_tok.value.lower().partition(":")[0]
                            if (
                                not expect_next
                                and not cur_tok.quoted
                                and cur_flag in _PS_START_PROCESS_FLAGS
                            ):
                                break
                            if cur_tok.raw.strip() == ",":
                                expect_next = True
                                i += 1
                                continue
                            expect_next = (not cur_tok.quoted) and cur_tok.raw.rstrip().endswith(",")
                            for sub_t in expand_ps_target_tokens(cur_tok):
                                if is_dynamic_token(sub_t, "ps"):
                                    has_dynamic_or_unknown = True
                                arg_vals.append(sub_t.value)
                            i += 1
                        continue
                    if flag_key == "-wd" or (
                        len(flag_key) >= 3
                        and flag_key.startswith("-wo")
                        and "-workingdirectory".startswith(flag_key)
                    ):
                        if colon_sep:
                            val_tok = split_ps_colon_value(tok)
                            if val_tok is not None and val_tok.value.strip():
                                if is_dynamic_token(val_tok, "ps"):
                                    has_dynamic_or_unknown = True
                                wd_override = val_tok.value.strip()
                            i += 1
                        elif i + 1 < len(args):
                            if is_dynamic_token(args[i + 1], "ps"):
                                has_dynamic_or_unknown = True
                            wd_override = args[i + 1].value.strip() or wd_override
                            i += 2
                        else:
                            i += 1
                        continue
                    if not colon_sep and flag_key in ("-verb", "-windowstyle", "-credential"):
                        if i + 1 >= len(args) or is_dynamic_token(args[i + 1], "ps"):
                            has_dynamic_or_unknown = True
                        i += 2
                    elif flag_key in _PS_START_PROCESS_FLAGS:
                        if colon_sep and is_dynamic_token(tok, "ps"):
                            has_dynamic_or_unknown = True
                        i += 1
                    else:
                        has_dynamic_or_unknown = True
                        i += 1
                    continue
                if not fp:
                    expanded_fp = expand_ps_target_tokens(tok)
                    if any(is_dynamic_token(sub_t, "ps") for sub_t in expanded_fp):
                        has_dynamic_or_unknown = True
                    fp = expanded_fp[0].value if expanded_fp else tv
                else:
                    for sub_t in expand_ps_target_tokens(tok):
                        if is_dynamic_token(sub_t, "ps"):
                            has_dynamic_or_unknown = True
                        arg_vals.append(sub_t.value)
                i += 1
            if fp:
                fp_norm = normalize_cmd_name(fp)
                sub_sh = (
                    "cmd"
                    if fp_norm == "cmd"
                    else ("posix" if fp_norm in ("bash", "sh", "wsl") else "ps")
                )
                # Win32 Start-Process joins ArgumentList array items with single spaces verbatim
                # (it does NOT re-quote each array element as a single argv token).
                raw_arg_str = " ".join(a for a in arg_vals if a.strip())
                joined = _quote_for_shell(fp, sub_sh) + (
                    " " + raw_arg_str if raw_arg_str else ""
                )
                eff_cwd = _combine_cwd(seg.cwd_override, wd_override)
                child_after_cd = False if (wd_override and _is_abs_cwd(wd_override)) else seg.after_cd
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(joined, plan)
                else:
                    if not seg.has_splat and not has_dynamic_or_unknown:
                        seg.expanded_wrapper = True
                    _expand_into(joined, sub_sh, depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        else:
            # cmd start [/B] [/WAIT] [/D path] ["title"] exe args...
            i = 0
            skipped_title = False
            wd_override = None
            has_dynamic_or_unknown = False
            while i < len(args):
                tv = args[i].value
                tl = tv.lower()
                if tl == "/d" and i + 1 < len(args):
                    if is_dynamic_token(args[i + 1], "cmd"):
                        has_dynamic_or_unknown = True
                    wd_override = args[i + 1].value.strip() or wd_override
                    i += 2
                    continue
                if tv.startswith("/"):
                    if tl not in (
                        "/b",
                        "/i",
                        "/min",
                        "/max",
                        "/separate",
                        "/shared",
                        "/low",
                        "/normal",
                        "/high",
                        "/realtime",
                        "/abovenormal",
                        "/belownormal",
                        "/wait",
                        "/w",
                    ) and not tl.startswith(("/node", "/affinity")):
                        has_dynamic_or_unknown = True
                    i += 1
                    continue
                if not skipped_title and args[i].quoted and i + 1 < len(args):
                    skipped_title = True
                    i += 1
                    continue
                break
            rem = args[i:]
            if rem:
                joined = " ".join(t.raw for t in rem)
                eff_cwd = _combine_cwd(seg.cwd_override, wd_override)
                child_after_cd = False if (wd_override and _is_abs_cwd(wd_override)) else seg.after_cd
                dynamic_payload = any(is_dynamic_token(t, "cmd") for t in rem)
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(joined, plan)
                else:
                    if not seg.has_splat and not has_dynamic_or_unknown and not dynamic_payload:
                        seg.expanded_wrapper = True
                    _expand_into(joined, "cmd", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        return

    # 6. node / bun / deno: agy-fast CLI check or inline -e / --eval
    if cmd in ("node", "bun", "deno"):
        if _try_expand_agy_fast_cli(seg, depth, plan):
            return
        i = 0
        while i < len(args):
            tl = args[i].value.lower()
            if tl in ("-e", "--eval", "-p", "--print") and i + 1 < len(args):
                if _inspect_inline_node(
                    args[i + 1].value, seg.after_cd, seg.cwd_override, plan, source_seg=seg
                ):
                    seg.verified_inline_delete = True
                return
            if tl.startswith(("--eval=", "--print=")):
                if _inspect_inline_node(
                    args[i].value.split("=", 1)[1], seg.after_cd, seg.cwd_override, plan, source_seg=seg
                ):
                    seg.verified_inline_delete = True
                return
            i += 1
        return

    # 7. python / python3 / py inline -c
    if cmd in ("python", "python3", "py", "pythonw"):
        i = 0
        while i < len(args):
            tv = args[i].value
            if tv == "-c" and i + 1 < len(args):
                if _inspect_inline_python(
                    args[i + 1].value, seg.after_cd, seg.cwd_override, plan, source_seg=seg
                ):
                    seg.verified_inline_delete = True
                return
            if tv.startswith("-c") and len(tv) > 2:
                if _inspect_inline_python(
                    tv[2:], seg.after_cd, seg.cwd_override, plan, source_seg=seg
                ):
                    seg.verified_inline_delete = True
                return
            i += 1
        return


def _expand_into(
    text: str,
    shell: str,
    depth: int,
    cwd_override: str | None,
    plan: ExpandedPlan,
    after_cd: bool = False,
    pipe_in: bool = False,
    initial_prev_raw: str = "",
    initial_pipe_prev_raws: list[str] | None = None,
) -> bool:
    if not text or not text.strip():
        return after_cd

    if shell == "ps":
        work_text = _strip_ps_outer_parens(_strip_ps_block_comments(text))
    elif shell == "cmd":
        work_text = _strip_cmd_outer_parens(text)
    else:
        work_text = text

    if not work_text or not work_text.strip():
        return after_cd

    plan.raw_texts.append((work_text, shell, cwd_override))

    if shell == "ps":
        raw_segs = _split_ps_raw_segments(work_text)
    elif shell == "cmd":
        raw_segs = _split_cmd_raw_segments(work_text)
    else:
        raw_segs = _split_posix_raw_segments(work_text)

    cd_seen = after_cd
    prev_raw = initial_prev_raw if pipe_in else ""
    pipe_chain: list[str] = (
        list(initial_pipe_prev_raws)
        if (pipe_in and initial_pipe_prev_raws)
        else ([initial_prev_raw] if (pipe_in and initial_prev_raw) else [])
    )
    for seg_idx, (raw_seg, seg_pipe_in) in enumerate(raw_segs):
        has_pipe_in = (pipe_in or seg_pipe_in) if seg_idx == 0 else seg_pipe_in
        if not has_pipe_in:
            pipe_chain = []
        # Handle parenthesized compound cmd group like `(a & b) & c`
        if (
            shell == "cmd"
            and raw_seg.startswith("(")
            and raw_seg.endswith(")")
            and _find_matching_delim(raw_seg, 0, "(", ")", "cmd") == len(raw_seg) - 1
        ):
            inner_cmd = raw_seg[1:-1].strip()
            if inner_cmd:
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(inner_cmd, plan)
                else:
                    sub_cd = _expand_into(
                        inner_cmd, "cmd", depth + 1, cwd_override, plan, after_cd=cd_seen
                    )
                    if sub_cd:
                        cd_seen = True
            prev_raw = raw_seg
            pipe_chain = pipe_chain + [raw_seg]
            continue

        # Extract embedded subexpressions/groupings/script blocks per segment so after_cd propagates accurately
        if shell == "ps":
            embedded = _extract_ps_embedded_exprs(raw_seg)
        elif shell == "posix":
            embedded = _extract_posix_embedded_exprs(raw_seg)
        else:
            embedded = []

        for sub_expr in embedded:
            if depth >= MAX_NEST_DEPTH:
                _record_depth_exceeded(sub_expr, plan)
            else:
                sub_cd = _expand_into(
                    sub_expr, shell, depth + 1, cwd_override, plan, after_cd=cd_seen
                )
                # PowerShell (...) / $(...) / &{...} execute in the same process working directory
                if shell == "ps" and sub_cd:
                    cd_seen = True

        seg_raw = raw_seg
        assigned_vars: list[tuple[str, str]] = []
        if shell == "ps":
            eff_seg = _strip_ps_assignment_prefix(_strip_ps_return_prefix(raw_seg))
            seg_raw = eff_seg
            toks, redirs_in = tokenize_ps(eff_seg)
            # Strip leading PowerShell call (&) and dot-source (.) operators
            had_call_op = False
            while toks and not toks[0].quoted and toks[0].value in ("&", "."):
                had_call_op = True
                toks = toks[1:]
            # Unwrap static expression/concatenation command names after &/. like &('gc') or &('g'+'c')
            if (
                had_call_op
                and toks
                and not toks[0].quoted
                and toks[0].raw.startswith("(")
                and toks[0].raw.endswith(")")
            ):
                unwrapped_cmd = _unwrap_ps_expr_item(toks[0].raw, 0)
                if len(unwrapped_cmd) == 1 and unwrapped_cmd[0].quoted:
                    toks = [unwrapped_cmd[0]] + toks[1:]
            assigned_vars = _extract_ps_assignments(raw_seg, toks)
        elif shell == "cmd":
            toks, redirs_in = tokenize_cmd(raw_seg)
            assigned_vars = _extract_cmd_assignments(raw_seg, toks)
        else:
            toks, redirs_in = tokenize_posix(raw_seg)
            assigned_vars = _extract_posix_assignments(toks)

        if not toks and not redirs_in:
            prev_raw = raw_seg
            pipe_chain = pipe_chain + [raw_seg]
            continue

        has_splat = False
        if shell == "ps":
            for t in toks[1:]:
                if _is_ps_splat_token(t):
                    has_splat = True
                    break

        seg = CommandSegment(
            shell=shell,
            tokens=toks,
            raw=seg_raw,
            has_pipe_in=has_pipe_in,
            after_cd=cd_seen,
            has_splat=has_splat,
            redirs_in=redirs_in,
            cwd_override=cwd_override,
            prev_raw=prev_raw if has_pipe_in else "",
            pipe_prev_raws=list(pipe_chain) if has_pipe_in else [],
            assigned_vars=assigned_vars,
        )
        plan.segments.append(seg)

        if toks:
            cname = normalize_cmd_name(toks[0].value)
            if shell == "ps" and cname in _PS_CD_CMDS:
                cd_seen = True
            elif shell == "cmd" and (cname in _CMD_CD_CMDS or _is_cmd_drive_switch(toks[0].value)):
                cd_seen = True
            elif shell == "posix" and cname in _POSIX_CD_CMDS:
                cd_seen = True

            _expand_wrapper_segment(seg, depth, plan)

        prev_raw = raw_seg
        pipe_chain = pipe_chain + [raw_seg]

    return cd_seen


def expand_command(text: str, shell: str = "ps", max_depth: int = MAX_NEST_DEPTH) -> ExpandedPlan:
    """Lex and recursively expand a command string under the specified shell ('ps', 'cmd', 'posix')."""
    plan = ExpandedPlan()
    start_depth = MAX_NEST_DEPTH - max_depth if max_depth < MAX_NEST_DEPTH else 0
    _expand_into(text, shell, start_depth, None, plan, after_cd=False)
    return plan
