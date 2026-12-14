"""Custom PowerShell / cmd / POSIX lexers, wrapper expansion, and encoded-command decoding.

Hot-path safe: only imports base64, json, ntpath, re, and agc.common.winpath (no shlex).
"""

from __future__ import annotations

import json
import ntpath
import re

from agc.common import winpath

MAX_NEST_DEPTH = 4

_PS_CD_CMDS = frozenset(
    {"cd", "chdir", "sl", "set-location", "pushd", "push-location", "popd", "pop-location"}
)
_CMD_CD_CMDS = frozenset({"cd", "chdir", "pushd", "popd"})
_POSIX_CD_CMDS = frozenset({"cd", "pushd", "popd"})
_CMD_DRIVE_SWITCH_RE = re.compile(r"^[A-Za-z]:$")

_HIGH_RISK_DELETE_RE = re.compile(
    r"(?i)\b(?:remove-item|ri|rm|rmdir|rd|del|erase|rmtree|rmsync|rimraf|robocopy|"
    r"unlink|unlinksync|rmdirsync|removedirs)\b"
)
_HIGH_RISK_OTHER_RE = re.compile(
    r"(?i)(?:\b(?:format-volume|clear-disk|initialize-disk|diskpart|format|"
    r"git|docker|psql|mysql|sqlite3|sqlcmd|duckdb|mongosh|clickhouse|invoke-sqlcmd|"
    r"get-content|select-string|format-hex|certutil|findstr|copy-item|cat|type|"
    r"drop\s+(?:database|schema|table)|truncate)\b|"
    r"\.env\b|id_rsa|id_ed25519|id_ecdsa|oauth|credentials|readall)"
)

_PY_DELETE_CALL_RE = re.compile(
    r"(?:shutil\s*\.\s*rmtree|\brmtree|os\s*\.\s*(?:remove|unlink|rmdir|removedirs))"
    r"\s*\(",
)
_PY_PATHLIB_DEL_RE = re.compile(
    r"(?:pathlib\s*\.\s*)?Path\s*\(([^)]*)\)\s*\.\s*(?:unlink|rmdir)\s*\("
)
_NODE_DELETE_CALL_RE = re.compile(
    r"(?:(?:require\s*\([^)]*\)(?:\s*\.\s*promises)?|fs|fsPromises|promises)\s*\.\s*"
    r"(?:rmSync|rm|rmdirSync|rmdir|unlinkSync|unlink)|"
    r"\b(?:rmSync|rmdirSync|unlinkSync|rimrafSync|rimraf))\s*\("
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
        "-useNewEnvironment".lower(),
        "-redirectstandarderror",
        "-redirectstandardinput",
        "-redirectstandardoutput",
        "-whatif",
        "-confirm",
    }
)
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=\s]+$")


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
    """Extract inner bodies of $(...), @(...), and unquoted {...} in PowerShell text."""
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
        if ch == "#" and (i == 0 or text[i - 1].isspace()):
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
        if i == n or s[i] in (" ", "\t"):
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

        if paren_depth == 0 and brace_depth == 0 and ch in (" ", "\t"):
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
    """Split a PowerShell token on unquoted commas (e.g. a,b or "a","b")."""
    if tok.quoted:
        return [tok]
    raw = tok.raw
    if "," not in raw:
        return [tok]

    parts: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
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
        if ch == ",":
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


_CMD_MULTI_SWITCH_RE = re.compile(r"^(?:/[A-Za-z0-9:+-]{1,12}){2,}$")


def _split_cmd_compact_switches(tokens: list[Token]) -> list[Token]:
    """Expand spaceless cmd switches like rd/s/q or /s/q into separate tokens."""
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
            if v.startswith("/") and _CMD_MULTI_SWITCH_RE.match(v):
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

        if s[i] == "<":
            i += 1
            while i < n and s[i] in (" ", "\t"):
                i += 1
            if i < n:
                t_val, next_i, _ = _read_cmd_token(s, i)
                if t_val:
                    redirs_in.append(t_val)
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
        if i == n or s[i] in (" ", "\t"):
            return "".join(buf), i, True
        # Continue reading unquoted suffix if attached
        while i < n and s[i] not in (" ", "\t", "<"):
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
        if ch in (" ", "\t", "<"):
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

        if segment[i] == "<":
            i += 1
            while i < n and segment[i] in (" ", "\t"):
                i += 1
            if i < n:
                t_val, next_i, _, _ = _read_posix_token(segment, i)
                if t_val:
                    redirs_in.append(t_val)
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
        if i == n or s[i] in (" ", "\t"):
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

        if ch in (" ", "\t", "<"):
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
    if not b64_text or not b64_text.strip():
        return None
    s = "".join(b64_text.split())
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
    if _HIGH_RISK_DELETE_RE.search(text):
        plan.depth_exceeded_delete = True
    elif _HIGH_RISK_OTHER_RE.search(text):
        plan.uncheckable_notes.append("nested command depth exceeded on high-risk payload")


def _extract_cli_json_commands(raw_str: str) -> tuple[list[tuple[str, str | None]], bool]:
    """Extract (cmd, cwd_override) pairs from an agy-fast CLI JSON argument."""
    s = raw_str.strip()
    if not s:
        return [], False
    try:
        parsed = json.loads(s)
    except ValueError:
        return [(s, None)], False

    out: list[tuple[str, str | None]] = []
    if isinstance(parsed, str):
        if parsed.strip():
            out.append((parsed, None))
        return out, False
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, str) and item.strip():
                out.append((item, None))
            elif isinstance(item, dict):
                c = item.get("command")
                if isinstance(c, str) and c.strip():
                    cw = item.get("cwd") or item.get("Cwd")
                    out.append((c, cw if isinstance(cw, str) and cw.strip() else None))
                elif c is not None and not isinstance(c, bool):
                    return out, True
            elif item is not None and not isinstance(item, bool):
                return out, True
        return out, False
    if isinstance(parsed, dict):
        base_cwd = parsed.get("cwd") or parsed.get("Cwd")
        base_cwd_s = base_cwd if isinstance(base_cwd, str) and base_cwd.strip() else None
        if "commands" in parsed:
            cmds_val = parsed["commands"]
            if isinstance(cmds_val, str):
                sub, unchk = _extract_cli_json_commands(cmds_val)
                for c, cw in sub:
                    out.append((c, cw or base_cwd_s))
                return out, unchk
            if isinstance(cmds_val, list):
                for item in cmds_val:
                    if isinstance(item, str) and item.strip():
                        out.append((item, base_cwd_s))
                    elif isinstance(item, dict):
                        c = item.get("command")
                        if isinstance(c, str) and c.strip():
                            cw = item.get("cwd") or item.get("Cwd")
                            eff = cw if isinstance(cw, str) and cw.strip() else base_cwd_s
                            out.append((c, eff))
                        elif c is not None and not isinstance(c, bool):
                            return out, True
        if "verify" in parsed:
            v = parsed["verify"]
            if isinstance(v, str) and v.strip():
                out.append((v, base_cwd_s))
            elif isinstance(v, dict):
                c = v.get("command")
                if isinstance(c, str) and c.strip():
                    cw = v.get("cwd") or v.get("Cwd")
                    eff = cw if isinstance(cw, str) and cw.strip() else base_cwd_s
                    out.append((c, eff))
        if "command" in parsed and isinstance(parsed["command"], str) and parsed["command"].strip():
            out.append((parsed["command"], base_cwd_s))
        return out, False
    return [], True


def _try_expand_agy_fast_cli(
    tokens: list[Token],
    depth: int,
    parent_cwd: str | None,
    plan: ExpandedPlan,
) -> bool:
    """Detect and expand `node ...mcp-server.mjs --cli check|checks|run_checks|apply_edits ...`."""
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
    if subcmd not in ("check", "checks", "run_checks", "apply_edits"):
        return False

    rest = tokens[cli_idx + 2 :]
    local_cwd: str | None = parent_cwd
    extracted: list[tuple[str, str | None]] = []
    saw_from_file = False
    saw_uncheckable = False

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
            if tl in ("--cwd", "-c") and i + 1 < len(rest):
                local_cwd = rest[i + 1].value.strip() or local_cwd
                i += 2
                continue
            if tl.startswith("--cwd="):
                local_cwd = tv.split("=", 1)[1].strip() or local_cwd
                i += 1
                continue
            if tl in ("--from-file", "--file") or tl.startswith("--from-file="):
                saw_from_file = True
                i += 2 if "=" not in tl and i + 1 < len(rest) else 1
                continue
            if tl in ("--json", "--input", "--args", "--commands", "--command", "--cmd", "--verify"):
                if i + 1 < len(rest):
                    items, unchk = _extract_cli_json_commands(rest[i + 1].value)
                    extracted.extend(items)
                    if unchk:
                        saw_uncheckable = True
                    i += 2
                    continue
            if any(tl.startswith(p) for p in ("--json=", "--input=", "--args=", "--commands=", "--command=", "--cmd=", "--verify=")):
                val = tv.split("=", 1)[1]
                items, unchk = _extract_cli_json_commands(val)
                extracted.extend(items)
                if unchk:
                    saw_uncheckable = True
                i += 1
                continue
            if tl in ("--timeout", "--max-output", "--format"):
                i += 2 if i + 1 < len(rest) else 1
                continue
            # Boolean flag like --compact, --verbose, --fail-fast
            i += 1
            continue

        if subcmd in ("check", "checks", "run_checks"):
            items, unchk = _extract_cli_json_commands(tv)
            extracted.extend(items)
            if unchk:
                saw_uncheckable = True
        i += 1

    if saw_from_file and subcmd in ("check", "checks", "run_checks"):
        plan.uncheckable_notes.append("agy-fast CLI check reads commands from external file")
    if saw_uncheckable:
        plan.uncheckable_notes.append("agy-fast CLI check contains uninspectable command entry")

    for cmd_text, item_cwd in extracted:
        eff_cwd = item_cwd or local_cwd
        if depth >= MAX_NEST_DEPTH:
            _record_depth_exceeded(cmd_text, plan)
            continue
        # agy-fast commands may run under PowerShell or cmd -> expand under BOTH lexers
        _expand_into(cmd_text, "ps", depth + 1, eff_cwd, plan)
        _expand_into(cmd_text, "cmd", depth + 1, eff_cwd, plan)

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
                        _expand_into(inner, "cmd", depth + 1, seg.cwd_override, plan)
                return
        return

    # 2. powershell / pwsh
    if cmd in ("powershell", "pwsh"):
        i = 0
        saw_file = False
        while i < len(args):
            tv = args[i].value
            tl = tv.lower()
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
                    _expand_into(decoded, "ps", depth + 1, seg.cwd_override, plan)
                return

            if _is_ps_command_flag(tv):
                rem = args[i + 1 :]
                if not rem:
                    return
                if len(rem) == 1 and rem[0].value == "-":
                    return
                inner = rem[0].value if len(rem) == 1 else " ".join(t.raw for t in rem)
                if inner.strip():
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner, plan)
                    else:
                        _expand_into(inner, "ps", depth + 1, seg.cwd_override, plan)
                return

            if _is_ps_file_flag(tv):
                saw_file = True
                i += 2
                continue

            if tv.startswith(("-", "/")):
                flag_name = tl[1:]
                # Flags taking a value
                if flag_name in (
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
                    "workingdirectory",
                    "wd",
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
                if inner.strip():
                    if depth >= MAX_NEST_DEPTH:
                        _record_depth_exceeded(inner, plan)
                    else:
                        _expand_into(inner, "ps", depth + 1, seg.cwd_override, plan)
            return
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
                            _expand_into(inner, "posix", depth + 1, seg.cwd_override, plan)
                return
            i += 1
        return

    if cmd == "wsl":
        i = 0
        while i < len(args):
            tv = args[i].value
            tl = tv.lower()
            if tv == "--":
                i += 1
                break
            if tl in ("-d", "--distribution", "-u", "--user", "--cd", "--shell-type"):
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
            if depth >= MAX_NEST_DEPTH:
                _record_depth_exceeded(inner, plan)
            else:
                _expand_into(inner, "posix", depth + 1, seg.cwd_override, plan)
        return

    # 4. Invoke-Expression / iex (PowerShell)
    if cmd in ("invoke-expression", "iex") and seg.shell == "ps":
        expr_parts: list[str] = []
        i = 0
        while i < len(args):
            tl = args[i].value.lower()
            if tl in ("-command", "-c"):
                i += 1
                continue
            if args[i].value.startswith("-") and not args[i].quoted:
                i += 1
                continue
            expr_parts.append(args[i].value)
            i += 1
        inner = _collapse_static_ps_concat(" ".join(expr_parts).strip())
        if inner:
            if depth >= MAX_NEST_DEPTH:
                _record_depth_exceeded(inner, plan)
            else:
                _expand_into(inner, "ps", depth + 1, seg.cwd_override, plan)
        return

    # 5. Start-Process / saps / start
    if cmd in ("start-process", "saps", "start"):
        if seg.shell == "ps":
            fp = ""
            arg_vals: list[str] = []
            i = 0
            while i < len(args):
                tv = args[i].value
                tl = tv.lower()
                if not args[i].quoted and tl.startswith("-") and (
                    tl == "-fp"
                    or (len(tl) >= 3 and "-filepath".startswith(tl))
                ):
                    if i + 1 < len(args):
                        fp = args[i + 1].value
                        i += 2
                        continue
                if not args[i].quoted and tl.startswith("-") and (
                    tl in ("-args", "-arg")
                    or (len(tl) >= 4 and "-argumentlist".startswith(tl))
                ):
                    i += 1
                    expect_next = False
                    while i < len(args):
                        cur_tok = args[i]
                        if (
                            not expect_next
                            and not cur_tok.quoted
                            and cur_tok.value.lower() in _PS_START_PROCESS_FLAGS
                        ):
                            break
                        if cur_tok.raw.strip() == ",":
                            expect_next = True
                            i += 1
                            continue
                        expect_next = (not cur_tok.quoted) and cur_tok.raw.rstrip().endswith(",")
                        for sub_t in split_ps_comma_items(cur_tok):
                            arg_vals.append(sub_t.value)
                        i += 1
                    continue
                if not args[i].quoted and tl.startswith("-"):
                    if tl in ("-workingdirectory", "-wd", "-verb", "-windowstyle", "-credential"):
                        i += 2
                    else:
                        i += 1
                    continue
                if not fp:
                    fp = tv
                else:
                    for sub_t in split_ps_comma_items(args[i]):
                        arg_vals.append(sub_t.value)
                i += 1
            if fp:
                fp_norm = normalize_cmd_name(fp)
                sub_sh = (
                    "cmd"
                    if fp_norm == "cmd"
                    else ("posix" if fp_norm in ("bash", "sh", "wsl") else "ps")
                )
                quoted_args = [_quote_for_shell(a, sub_sh) for a in arg_vals]
                joined = _quote_for_shell(fp, sub_sh) + (
                    " " + " ".join(quoted_args) if quoted_args else ""
                )
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(joined, plan)
                else:
                    _expand_into(joined, sub_sh, depth + 1, seg.cwd_override, plan)
        else:
            # cmd start [/B] [/WAIT] ["title"] exe args...
            i = 0
            skipped_title = False
            while i < len(args):
                tv = args[i].value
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
                if depth >= MAX_NEST_DEPTH:
                    _record_depth_exceeded(joined, plan)
                else:
                    _expand_into(joined, "cmd", depth + 1, seg.cwd_override, plan)
        return

    # 6. node / bun / deno: agy-fast CLI check or inline -e / --eval
    if cmd in ("node", "bun", "deno"):
        if _try_expand_agy_fast_cli(seg.tokens, depth, seg.cwd_override, plan):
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
) -> None:
    if not text or not text.strip():
        return

    plan.raw_texts.append((text, shell, cwd_override))

    # Extract embedded subexpressions/script blocks
    if shell == "ps":
        embedded = _extract_ps_embedded_exprs(text)
        raw_segs = _split_ps_raw_segments(text)
    elif shell == "cmd":
        embedded = []
        raw_segs = _split_cmd_raw_segments(text)
    else:
        embedded = _extract_posix_embedded_exprs(text)
        raw_segs = _split_posix_raw_segments(text)

    for sub_expr in embedded:
        if depth >= MAX_NEST_DEPTH:
            _record_depth_exceeded(sub_expr, plan)
        else:
            _expand_into(sub_expr, shell, depth + 1, cwd_override, plan)

    cd_seen = False
    prev_raw = ""
    for raw_seg, has_pipe_in in raw_segs:
        if shell == "ps":
            toks, redirs_in = tokenize_ps(raw_seg)
            # Strip leading PowerShell call (&) and dot-source (.) operators
            while toks and not toks[0].quoted and toks[0].value in ("&", "."):
                toks = toks[1:]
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
            elif shell == "cmd" and (cname in _CMD_CD_CMDS or _CMD_DRIVE_SWITCH_RE.match(toks[0].value)):
                cd_seen = True
            elif shell == "posix" and cname in _POSIX_CD_CMDS:
                cd_seen = True

            _expand_wrapper_segment(seg, depth, plan)

        prev_raw = raw_seg


def expand_command(text: str, shell: str = "ps", max_depth: int = MAX_NEST_DEPTH) -> ExpandedPlan:
    """Lex and recursively expand a command string under the specified shell ('ps', 'cmd', 'posix')."""
    plan = ExpandedPlan()
    start_depth = MAX_NEST_DEPTH - max_depth if max_depth < MAX_NEST_DEPTH else 0
    _expand_into(text, shell, start_depth, None, plan)
    return plan
