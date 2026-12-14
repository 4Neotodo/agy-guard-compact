"""Custom PowerShell / cmd / POSIX lexers, wrapper expansion, and encoded-command decoding.

Hot-path safe: only imports base64, json, ntpath, re, and agc.common.winpath (no shlex).
"""

from __future__ import annotations

import re

from agc.common import winpath

MAX_NEST_DEPTH = 4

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


class InlineDelete:
    __slots__ = ("targets", "unresolved", "after_cd", "shell", "cwd_override")

    def __init__(
        self,
        targets: list[str],
        unresolved: bool,
        after_cd: bool,
        shell: str,
        cwd_override: str | None = None,
    ) -> None:
        self.targets = targets
        self.unresolved = unresolved
        self.after_cd = after_cd
        self.shell = shell
        self.cwd_override = cwd_override


class ExpandedPlan:
    __slots__ = (
        "segments",
        "inline_deletes",
        "uncheckable_notes",
        "depth_exceeded_delete",
        "raw_texts",
    )

    def __init__(self) -> None:
        self.segments: list[CommandSegment] = []
        self.inline_deletes: list[InlineDelete] = []
        self.uncheckable_notes: list[str] = []
        self.depth_exceeded_delete: bool = False
        self.raw_texts: list[tuple[str, str, str | None]] = []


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
        ch.isalnum() or ch == "_" for ch in v[1:]
    )


def _find_matching_delim(text: str, start: int, open_ch: str, close_ch: str, shell: str) -> int:
    """Given text[start] == open_ch, return index of matching close_ch or -1."""
    n = len(text)
    depth = 0
    i = start
    in_sq = False
    in_dq = False
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if shell == "ps" and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if shell == "ps" and ch == "`" and i + 1 < n:
                i += 2
                continue
            if shell == "posix" and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                if shell == "ps" and i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if shell == "ps" and ch == "`" and i + 1 < n:
            i += 2
            continue
        if shell == "posix" and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'" and shell in ("ps", "posix"):
            in_sq = True
            i += 1
            continue
        if ch == '"':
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
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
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
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "`" and i + 1 < n:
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
        if ch == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in (";", "|", "&", "(", "{")):
            nl = text.find("\n", i)
            if nl == -1:
                break
            i = nl + 1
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
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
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
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if paren_depth == 0 and brace_depth == 0:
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
            if ch == "<" and i + 1 < n and text[i + 1] == "#":
                end_c = text.find("#>", i + 2)
                if end_c == -1:
                    break
                i = end_c + 2
                continue
            if ch in (";", "\n", "\r"):
                raw_seg = text[seg_start:i].strip()
                if raw_seg:
                    out.append((raw_seg, pipe_in))
                pipe_in = False
                i += 1
                seg_start = i
                continue
            if ch == "&" and i + 1 < n and text[i + 1] == "&":
                raw_seg = text[seg_start:i].strip()
                if raw_seg:
                    out.append((raw_seg, pipe_in))
                pipe_in = False
                i += 2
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
    """Tokenize a single PowerShell command segment, handling backticks, quotes, and --%."""
    tokens: list[Token] = []
    redirs_in: list[str] = []
    n = len(segment)
    i = 0

    while i < n:
        while i < n and segment[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break

        # Stop-parsing marker --%
        if segment[i : i + 3] == "--%" and (i + 3 == n or segment[i + 3].isspace()):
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
                and segment[i + 1] in (" ", "\t", "'", '"', "(", "{", "$", "&")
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
            while i < n and segment[i] in (" ", "\t"):
                i += 1
            if i < n:
                _, next_i, _, _ = _read_ps_token(segment, i)
                i = next_i
            continue

        # Redirection operator
        if segment[i] == "<":
            i += 1
            while i < n and segment[i] in (" ", "\t"):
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

    if i < n and s[i] in ("'", '"'):
        qc = s[i]
        q_start = i
        i += 1
        inner: list[str] = []
        while i < n:
            ch = s[i]
            if qc == "'":
                if ch == "'":
                    if i + 1 < n and s[i + 1] == "'":
                        inner.append("'")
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
                if ch == '"':
                    if i + 1 < n and s[i + 1] == '"':
                        inner.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                inner.append(ch)
                i += 1
        if i == n or s[i] in (" ", "\t", ">", "<"):
            return "".join(inner), i, True, qc
        # Quoted prefix followed directly by more chars (e.g. "a","b") -> parse as composite raw token
        i = q_start

    in_sq = False
    in_dq = False
    paren_depth = 0
    brace_depth = 0
    while i < n:
        ch = s[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    buf.append("'")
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
            if ch == '"':
                if i + 1 < n and s[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                in_dq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        if paren_depth == 0 and brace_depth == 0 and ch in (" ", "\t", ">", "<"):
            break
        if ch == "`" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "\r" and i + 2 < n and s[i + 2] == "\n":
                i += 3
                continue
            if nxt == "\n":
                i += 2
                continue
            buf.append(_ps_unescape_char(nxt))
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

    return "".join(buf), i, whole_quoted, qchar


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
            if ch == "'":
                if i + 1 < n and raw[i + 1] == "'":
                    cur.append("'")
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
            if ch == '"':
                if i + 1 < n and raw[i + 1] == '"':
                    cur.append('"')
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
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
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
            if ch == "'":
                if i + 1 < n and body[i + 1] == "'":
                    cur.append("'")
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
            if ch == '"':
                if i + 1 < n and body[i + 1] == '"':
                    cur.append('"')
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
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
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
            if ch == "," or (split_semicolon and ch in (";", "\n", "\r")):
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
    if s[0] in ("'", '"'):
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
            return [Token(collapsed, s, True, "'")]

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


def _split_cmd_raw_segments(text: str) -> list[tuple[str, bool]]:
    """Split cmd.exe text into (raw_segment, has_pipe_in) pairs, respecting ^ escapes and quotes."""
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


def _inspect_inline_python(code: str, after_cd: bool, cwd_override: str | None, plan: ExpandedPlan) -> None:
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
        plan.inline_deletes.append(InlineDelete(targets, unresolved, after_cd, "ps", cwd_override))


def _inspect_inline_node(code: str, after_cd: bool, cwd_override: str | None, plan: ExpandedPlan) -> None:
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
        plan.inline_deletes.append(InlineDelete(targets, unresolved, after_cd, "ps", cwd_override))


def _record_depth_exceeded(text: str, plan: ExpandedPlan) -> None:
    global _HIGH_RISK_DELETE_RE, _HIGH_RISK_OTHER_RE
    if _HIGH_RISK_DELETE_RE is None:
        _HIGH_RISK_DELETE_RE = re.compile(
            r"(?i)\b(?:remove-item|ri|rm|rmdir|rd|del|erase|rmtree|rmsync|rimraf|robocopy|"
            r"unlink|unlinksync|rmdirsync|removedirs)\b"
        )
    if _HIGH_RISK_OTHER_RE is None:
        _HIGH_RISK_OTHER_RE = re.compile(
            r"(?i)(?:\b(?:format-volume|clear-disk|initialize-disk|diskpart|format|"
            r"git|docker|psql|mysql|sqlite3|sqlcmd|duckdb|mongosh|clickhouse|invoke-sqlcmd|"
            r"get-content|select-string|format-hex|certutil|findstr|copy-item|cat|type|"
            r"drop\s+(?:database|schema|table)|truncate)\b|"
            r"\.env\b|id_rsa|id_ed25519|id_ecdsa|oauth|credentials|readall)"
        )
    if _HIGH_RISK_DELETE_RE.search(text):
        plan.depth_exceeded_delete = True
    elif _HIGH_RISK_OTHER_RE.search(text):
        plan.uncheckable_notes.append("nested command depth exceeded on high-risk payload")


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
) -> tuple[list[tuple[str, str | None]], str | None, bool]:
    """Extract ((cmd, item_cwd) pairs, json_top_cwd, saw_uncheckable) from an agy-fast CLI arg."""
    s = raw_str.strip()
    if not s:
        return [], None, False
    import json

    try:
        parsed = json.loads(s)
    except ValueError:
        if allow_raw_cmd:
            return [(s, None)], None, False
        if winpath.has_unexpanded_vars(s):
            return [], None, True
        return [], None, True

    out: list[tuple[str, str | None]] = []
    if isinstance(parsed, str):
        if parsed.strip():
            out.append((parsed, None))
        return out, None, False
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, str) and item.strip():
                out.append((item, None))
            elif isinstance(item, dict):
                c = item.get("command")
                if isinstance(c, str) and c.strip():
                    cw = item.get("cwd") or item.get("Cwd")
                    out.append((c, cw.strip() if isinstance(cw, str) and cw.strip() else None))
                elif c is not None and not isinstance(c, bool):
                    return out, None, True
            elif item is not None and not isinstance(item, bool):
                return out, None, True
        return out, None, False
    if isinstance(parsed, dict):
        base_cwd = parsed.get("cwd") or parsed.get("Cwd")
        base_cwd_s = base_cwd.strip() if isinstance(base_cwd, str) and base_cwd.strip() else None
        saw_unchk = False
        if "commands" in parsed:
            cmds_val = parsed["commands"]
            if isinstance(cmds_val, str):
                sub, sub_top, unchk = _extract_cli_json_commands(cmds_val, allow_raw_cmd=False)
                for c, cw in sub:
                    out.append((c, _combine_cwd(sub_top, cw)))
                if unchk:
                    saw_unchk = True
            elif isinstance(cmds_val, list):
                for item in cmds_val:
                    if isinstance(item, str) and item.strip():
                        out.append((item, None))
                    elif isinstance(item, dict):
                        c = item.get("command")
                        if isinstance(c, str) and c.strip():
                            cw = item.get("cwd") or item.get("Cwd")
                            item_cw = cw.strip() if isinstance(cw, str) and cw.strip() else None
                            out.append((c, item_cw))
                        elif c is not None and not isinstance(c, bool):
                            saw_unchk = True
                    elif item is not None and not isinstance(item, bool):
                        saw_unchk = True
            elif cmds_val is not None and not isinstance(cmds_val, bool):
                saw_unchk = True
        if "verify" in parsed:
            v = parsed["verify"]
            if isinstance(v, str) and v.strip():
                out.append((v, None))
            elif isinstance(v, dict):
                c = v.get("command")
                if isinstance(c, str) and c.strip():
                    cw = v.get("cwd") or v.get("Cwd")
                    item_cw = cw.strip() if isinstance(cw, str) and cw.strip() else None
                    out.append((c, item_cw))
                elif c is not None and not isinstance(c, bool):
                    saw_unchk = True
            elif v is not None and not isinstance(v, bool):
                saw_unchk = True
        if "command" in parsed and isinstance(parsed["command"], str) and parsed["command"].strip():
            out.append((parsed["command"], None))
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

    subcmd = tokens[cli_idx + 1].value.lower()
    is_check = subcmd in ("check", "checks", "run_checks")
    is_edit = subcmd in ("edit", "apply_edits")
    if not (is_check or is_edit):
        return False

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
                            items, _, unchk = _extract_cli_json_commands(vval, allow_raw_cmd=True)
                            extracted.extend(items)
                            if unchk:
                                saw_uncheckable = True
                        else:
                            extracted.append((vval, None))
                    i += 2
                    continue
            if tl.startswith("--verify="):
                vval = tv.split("=", 1)[1].strip()
                if vval:
                    if vval.startswith("{"):
                        items, _, unchk = _extract_cli_json_commands(vval, allow_raw_cmd=True)
                        extracted.extend(items)
                        if unchk:
                            saw_uncheckable = True
                    else:
                        extracted.append((vval, None))
                i += 1
                continue
            if tl in ("--json", "--input", "--args", "--commands", "--command", "--cmd"):
                if i + 1 < len(rest):
                    allow_raw = tl in ("--command", "--cmd")
                    if tl in ("--json", "--input", "--args"):
                        saw_json = True
                    items, j_cwd, unchk = _extract_cli_json_commands(
                        rest[i + 1].value, allow_raw_cmd=allow_raw
                    )
                    if j_cwd:
                        json_top_cwd = j_cwd
                    extracted.extend(items)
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
                items, j_cwd, unchk = _extract_cli_json_commands(val, allow_raw_cmd=allow_raw)
                if j_cwd:
                    json_top_cwd = j_cwd
                extracted.extend(items)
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
            # Boolean flag like --compact, --full, --best-effort, --dry-run, --diff, --verbose
            i += 1
            continue

        if is_check:
            has_positionals = True
            items, j_cwd, unchk = _extract_cli_json_commands(tv, allow_raw_cmd=True)
            if j_cwd:
                json_top_cwd = j_cwd
            extracted.extend(items)
            if unchk:
                saw_uncheckable = True
        i += 1

    if saw_help:
        return True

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
        plan.uncheckable_notes.append("agy-fast CLI reads executable payload from implicit stdin")
    if saw_uncheckable:
        plan.uncheckable_notes.append("agy-fast CLI contains uninspectable command entry")

    # Priority matching mcp-server.mjs: CLI --cwd overrides JSON top-level cwd;
    # relative top/item cwds resolve hierarchically against their parent cwd.
    raw_top = cli_cwd if cli_cwd is not None else json_top_cwd
    top_cwd = _combine_cwd(parent_cwd, raw_top)

    for cmd_text, item_cwd in extracted:
        eff_cwd = _combine_cwd(top_cwd, item_cwd)
        child_after_cd = False if (eff_cwd and _is_abs_cwd(eff_cwd)) else seg.after_cd
        if depth >= MAX_NEST_DEPTH:
            _record_depth_exceeded(cmd_text, plan)
            continue
        # agy-fast commands may run under PowerShell or cmd -> expand under BOTH lexers
        _expand_into(cmd_text, "ps", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        _expand_into(cmd_text, "cmd", depth + 1, eff_cwd, plan, after_cd=child_after_cd)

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
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    cur.append("'")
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
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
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
        if len(p) >= 2 and p[0] == p[-1] and p[0] in ("'", '"'):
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

    # 1. cmd /c or cmd /k
    if cmd == "cmd":
        for idx, tok in enumerate(args):
            tl = tok.value.lower()
            if tl in ("/c", "/k"):
                rem = args[idx + 1 :]
                if not rem:
                    return
                if len(rem) == 1:
                    inner = rem[0].value
                else:
                    m = re.search(r"(?i)(?:^|[\s/]|cmd(?:\.exe)?)/[ck](?:\s+|$)", seg.raw)
                    if m:
                        inner = _strip_outer_quotes(seg.raw[m.end() :])
                    else:
                        inner = " ".join(t.raw for t in rem)
                if inner.strip():
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner, plan)
                    else:
                        _expand_into(
                            inner, "cmd", depth + 1, seg.cwd_override, plan, after_cd=seg.after_cd
                        )
                return
        return

    # 2. powershell / pwsh
    if cmd in ("powershell", "pwsh"):
        i = 0
        saw_file = False
        wd_override: str | None = None
        while i < len(args):
            tv = args[i].value
            tl = tv.lower()
            is_wd, inline_wd = _match_ps_wd_flag(tv)
            if is_wd:
                if inline_wd is not None:
                    wd_override = inline_wd.strip() or wd_override
                    i += 1
                elif i + 1 < len(args):
                    wd_override = args[i + 1].value.strip() or wd_override
                    i += 2
                else:
                    i += 1
                continue

            eff_cwd = _combine_cwd(seg.cwd_override, wd_override)
            child_after_cd = False if (wd_override and _is_abs_cwd(wd_override)) else seg.after_cd

            if _is_ps_encoded_flag(tv):
                if i + 1 >= len(args):
                    plan.uncheckable_notes.append("encoded PowerShell command missing payload")
                    return
                decoded = _decode_ps_encoded_command(args[i + 1].value)
                if decoded is None:
                    plan.uncheckable_notes.append("encoded PowerShell command failed Base64/UTF-16LE decode")
                    return
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(decoded, plan)
                else:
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
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner_s, plan)
                    else:
                        _expand_into(inner_s, "ps", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
                return

            if _is_ps_file_flag(tv):
                saw_file = True
                i += 2
                continue

            if tv.startswith(("-", "/")):
                flag_name = tl[1:].partition(":")[0]
                # Flags taking a value
                if ":" not in tl and flag_name in (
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
                    "version",
                    "v",
                ):
                    i += 2
                    continue
                i += 1
                continue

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
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner_s, plan)
                    else:
                        _expand_into(inner_s, "ps", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
            return

        if not saw_file and (seg.has_pipe_in or bool(seg.redirs_in)):
            plan.uncheckable_notes.append("PowerShell reads executable commands from piped stdin")
        return

    # 3. bash / sh / dash / zsh / git-bash / wsl
    if cmd in ("bash", "sh", "dash", "zsh", "git-bash"):
        i = 0
        while i < len(args):
            tv = args[i].value
            if tv == "--":
                break
            if tv.startswith("-") and not tv.startswith("--") and "c" in tv[1:]:
                if i + 1 < len(args):
                    inner = args[i + 1].value
                    if inner.strip():
                        if depth >= MAX_NEST_DEPTH:
                            _record_depth_exceeded(inner, plan)
                        else:
                            _expand_into(
                                inner, "posix", depth + 1, seg.cwd_override, plan, after_cd=seg.after_cd
                            )
                return
            i += 1
        return

    if cmd == "wsl":
        i = 0
        wd_override = None
        while i < len(args):
            tv = args[i].value
            tl = tv.lower()
            if tv == "--":
                i += 1
                break
            if tl == "--cd" and i + 1 < len(args):
                wd_override = args[i + 1].value.strip() or wd_override
                i += 2
                continue
            if tl.startswith("--cd="):
                wd_override = tv.split("=", 1)[1].strip() or wd_override
                i += 1
                continue
            if tl in ("-d", "--distribution", "-u", "--user", "--shell-type"):
                i += 2
                continue
            if tl in ("-e", "--exec"):
                i += 1
                break
            if tv.startswith("-"):
                i += 1
                continue
            break
        rem = args[i:]
        if rem:
            inner = " ".join(t.raw for t in rem)
            eff_cwd = _combine_cwd(seg.cwd_override, wd_override)
            child_after_cd = False if (wd_override and _is_abs_cwd(wd_override)) else seg.after_cd
            if depth >= MAX_NEST_DEPTH:
                _record_depth_exceeded(inner, plan)
            else:
                _expand_into(inner, "posix", depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        return

    # 4. Invoke-Expression / iex (PowerShell)
    if cmd in ("invoke-expression", "iex") and seg.shell == "ps":
        expr_toks: list[Token] = []
        i = 0
        while i < len(args):
            tl = args[i].value.lower()
            if tl in ("-command", "-c") and not args[i].quoted:
                i += 1
                continue
            if args[i].value.startswith("-") and not args[i].quoted:
                i += 1
                continue
            expr_toks.append(args[i])
            i += 1
        if not expr_toks:
            if seg.has_pipe_in or seg.redirs_in:
                plan.uncheckable_notes.append("Invoke-Expression piped payload cannot be statically inspected")
            return
        expr_parts = [t.value for t in expr_toks]
        inner = _collapse_static_ps_concat(" ".join(expr_parts).strip())
        if len(expr_toks) == 1 and not expr_toks[0].quoted and inner.startswith("$") and _get_ps_pure_var_re().match(inner):
            plan.uncheckable_notes.append("Invoke-Expression variable payload cannot be statically inspected")
            return
        if inner:
            if depth >= MAX_NEST_DEPTH:
                _record_depth_exceeded(inner, plan)
            else:
                _expand_into(inner, "ps", depth + 1, seg.cwd_override, plan, after_cd=seg.after_cd)
        return

    # 5. Start-Process / saps / start
    if cmd in ("start-process", "saps", "start"):
        if seg.shell == "ps":
            fp = ""
            arg_vals: list[str] = []
            wd_override = None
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
                                    fp = expanded_fp[0].value
                            i += 1
                            continue
                        if i + 1 < len(args):
                            expanded_fp = expand_ps_target_tokens(args[i + 1])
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
                                wd_override = val_tok.value.strip()
                            i += 1
                        elif i + 1 < len(args):
                            wd_override = args[i + 1].value.strip() or wd_override
                            i += 2
                        else:
                            i += 1
                        continue
                    if not colon_sep and flag_key in ("-verb", "-windowstyle", "-credential"):
                        i += 2
                    else:
                        i += 1
                    continue
                if not fp:
                    expanded_fp = expand_ps_target_tokens(tok)
                    fp = expanded_fp[0].value if expanded_fp else tv
                else:
                    for sub_t in expand_ps_target_tokens(tok):
                        arg_vals.append(sub_t.value)
                i += 1
            if fp:
                fp_norm = normalize_cmd_name(fp)
                sub_sh = (
                    "cmd"
                    if fp_norm == "cmd"
                    else ("posix" if fp_norm in ("bash", "sh", "wsl") else "ps")
                )
                # Win32 Start-Process passes a single ArgumentList string directly as the child
                # command-line arguments (not as one quoted argv[1] token).
                if len(arg_vals) == 1:
                    joined = _quote_for_shell(fp, sub_sh) + (
                        " " + arg_vals[0] if arg_vals[0].strip() else ""
                    )
                else:
                    quoted_args = [_quote_for_shell(a, sub_sh) for a in arg_vals]
                    joined = _quote_for_shell(fp, sub_sh) + (
                        " " + " ".join(quoted_args) if quoted_args else ""
                    )
                eff_cwd = _combine_cwd(seg.cwd_override, wd_override)
                child_after_cd = False if (wd_override and _is_abs_cwd(wd_override)) else seg.after_cd
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(joined, plan)
                else:
                    _expand_into(joined, sub_sh, depth + 1, eff_cwd, plan, after_cd=child_after_cd)
        else:
            # cmd start [/B] [/WAIT] [/D path] ["title"] exe args...
            i = 0
            skipped_title = False
            wd_override = None
            while i < len(args):
                tv = args[i].value
                tl = tv.lower()
                if tl == "/d" and i + 1 < len(args):
                    wd_override = args[i + 1].value.strip() or wd_override
                    i += 2
                    continue
                if tv.startswith("/"):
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
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(joined, plan)
                else:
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
                _inspect_inline_node(args[i + 1].value, seg.after_cd, seg.cwd_override, plan)
                return
            if tl.startswith(("--eval=", "--print=")):
                _inspect_inline_node(args[i].value.split("=", 1)[1], seg.after_cd, seg.cwd_override, plan)
                return
            i += 1
        return

    # 7. python / python3 / py inline -c
    if cmd in ("python", "python3", "py", "pythonw"):
        i = 0
        while i < len(args):
            tv = args[i].value
            if tv == "-c" and i + 1 < len(args):
                _inspect_inline_python(args[i + 1].value, seg.after_cd, seg.cwd_override, plan)
                return
            if tv.startswith("-c") and len(tv) > 2:
                _inspect_inline_python(tv[2:], seg.after_cd, seg.cwd_override, plan)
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
) -> bool:
    if not text or not text.strip():
        return after_cd

    work_text = _strip_ps_outer_parens(text) if shell == "ps" else text
    plan.raw_texts.append((work_text, shell, cwd_override))

    if shell == "ps":
        raw_segs = _split_ps_raw_segments(work_text)
    elif shell == "cmd":
        raw_segs = _split_cmd_raw_segments(work_text)
    else:
        raw_segs = _split_posix_raw_segments(work_text)

    cd_seen = after_cd
    prev_raw = ""
    for raw_seg, has_pipe_in in raw_segs:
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

        if shell == "ps":
            eff_seg = _strip_ps_assignment_prefix(raw_seg)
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
        elif shell == "cmd":
            toks, redirs_in = tokenize_cmd(raw_seg)
        else:
            toks, redirs_in = tokenize_posix(raw_seg)

        if not toks and not redirs_in:
            prev_raw = raw_seg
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
            raw=raw_seg,
            has_pipe_in=has_pipe_in,
            after_cd=cd_seen,
            has_splat=has_splat,
            redirs_in=redirs_in,
            cwd_override=cwd_override,
            prev_raw=prev_raw if has_pipe_in else "",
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

    return cd_seen


def expand_command(text: str, shell: str = "ps", max_depth: int = MAX_NEST_DEPTH) -> ExpandedPlan:
    """Lex and recursively expand a command string under the specified shell ('ps', 'cmd', 'posix')."""
    plan = ExpandedPlan()
    start_depth = MAX_NEST_DEPTH - max_depth if max_depth < MAX_NEST_DEPTH else 0
    _expand_into(text, shell, start_depth, None, plan, after_cd=False)
    return plan
