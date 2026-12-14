"""Recursive deletion guard rules: D-CRIT, D-OUT, A-ROOT, A-UNRES.

Hot-path safe: only imports ntpath, re, agc.common.winpath, agc.guard.lexer, agc.guard.paths.
"""

from __future__ import annotations

import ntpath
import re

from agc.common import winpath
from agc.guard import lexer, paths

_PS_DELETE_CMDS = frozenset({"remove-item", "ri", "rm", "rmdir", "rd", "del", "erase"})
_CMD_RMDIR_CMDS = frozenset({"rd", "rmdir"})
_CMD_DEL_CMDS = frozenset({"del", "erase"})

_PS_VALUE_FLAGS = frozenset(
    {
        "include",
        "exclude",
        "filter",
        "credential",
        "stream",
        "erroraction",
        "ea",
        "warningaction",
        "wa",
        "errorvariable",
        "ev",
        "outvariable",
        "ov",
        "outbuffer",
        "ob",
        "pipelinevariable",
        "pv",
        "informationaction",
        "infa",
        "informationvariable",
        "iv",
        "progressaction",
    }
)
_PS_BOOL_LITERAL_VALS = frozenset({"$true", "true", "1", "$false", "false", "0"})
_PS_POSIX_COMPAT_SHORT = frozenset({"f", "i", "v", "d", "rf", "fr", "rfi", "fri", "rvf", "frv", "recursive"})
_PS_POSIX_COMPAT_LONG = frozenset({"--force", "--recursive", "--interactive", "--verbose", "--dir"})
_POSIX_RM_SHORT_CHARS = frozenset("fiIrRdv")
_POSIX_RM_LONG_BOOL = frozenset(
    {
        "--force",
        "--interactive",
        "--one-file-system",
        "--no-preserve-root",
        "--preserve-root",
        "--recursive",
        "--dir",
        "--verbose",
        "--help",
        "--version",
    }
)
_POSIX_RM_LONG_EQ = frozenset({"--interactive", "--preserve-root"})
_ROBOCOPY_KNOWN_SWITCHES = frozenset(
    {
        "s",
        "e",
        "mir",
        "purge",
        "mov",
        "move",
        "copyall",
        "nocopy",
        "sec",
        "z",
        "b",
        "zb",
        "j",
        "efsraw",
        "mt",
        "nfl",
        "ndl",
        "njh",
        "njs",
        "np",
        "ns",
        "nc",
        "tee",
        "v",
        "ts",
        "fp",
        "bytes",
        "xo",
        "xc",
        "xn",
        "xl",
        "xx",
        "is",
        "it",
        "l",
        "xd",
        "xf",
        "fat",
        "256",
        "pf",
        "sl",
        "create",
        "fft",
        "dst",
        "nodst",
        "compress",
        "im",
    }
)
_ROBOCOPY_KNOWN_PREFIXES = (
    "copy:",
    "dcopy:",
    "mt:",
    "r:",
    "w:",
    "log:",
    "log+:",
    "unilog:",
    "unilog+:",
    "lev:",
    "max:",
    "min:",
    "maxage:",
    "minage:",
    "ia:",
    "xa:",
    "a+:",
    "a-:",
    "mon:",
    "mot:",
    "rh:",
    "ipg:",
)

_ABS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")

_RULE_RANK = {
    "D-CRIT": 100,
    "D-OUT": 90,
    "A-ROOT": 50,
    "A-UNRES": 45,
}

_RULE_SPEC = {
    "critical": ("deny", "D-CRIT", "recursive delete targets critical system or user path"),
    "outside": ("deny", "D-OUT", "recursive delete targets path outside authorized safe roots"),
    "safe_root": ("force_ask", "A-ROOT", "recursive delete targets safe root or its .git directory"),
    "unresolved": ("force_ask", "A-UNRES", "recursive delete target cannot be statically resolved"),
}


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


def _resolve_effective_base(
    cwd_override: str | None,
    unit_base: str | None,
    unit_unknown: bool,
    environ: dict[str, str],
) -> tuple[str | None, bool]:
    if not cwd_override:
        return unit_base, unit_unknown
    expanded = winpath.expand_vars(cwd_override.strip(), environ)
    if (
        not expanded
        or winpath.has_unexpanded_vars(expanded)
        or winpath.is_drive_relative(expanded)
        or winpath.is_device_path(expanded)
    ):
        return None, True
    if _ABS_DRIVE_RE.match(expanded) or winpath.is_unc(expanded):
        return winpath.normalize(expanded), False
    if unit_unknown or not unit_base:
        return None, True
    return winpath.normalize(ntpath.join(unit_base, expanded)), False


def _assess_to_hit(kind: str) -> tuple[str, str, str] | None:
    return _RULE_SPEC.get(kind)


def _has_dynamic_arg(args: list[lexer.Token], shell: str) -> bool:
    """Return True if any argument token contains a dynamic expression, variable, or FOR ref."""
    for tok in args:
        if lexer.is_dynamic_token(tok, shell):
            return True
    return False


def _is_ps_known_bool_switch(name: str) -> bool:
    if name in ("fo", "for", "forc", "force", "cf", "vb", "db", "usetx", "usetransaction"):
        return True
    if name in _PS_POSIX_COMPAT_SHORT:
        return True
    if len(name) >= 2 and (
        "confirm".startswith(name) or "verbose".startswith(name) or "debug".startswith(name)
    ):
        return True
    return False


def _is_ps_recurse_flag(name: str, has_colon: bool, val: str) -> tuple[bool, bool]:
    """Return (matched, recurse_enabled)."""
    if name in ("r",) or (len(name) >= 2 and "recurse".startswith(name)):
        if has_colon and val.lower() in ("$false", "false", "0"):
            return True, False
        return True, True
    if not has_colon and name in ("rf", "fr", "rfi", "fri", "rvf", "frv", "recursive"):
        return True, True
    return False, False


def _is_ps_whatif_flag(name: str, has_colon: bool, val: str) -> tuple[bool, bool]:
    """Return (matched, whatif_enabled). Only literal -WhatIf or -WhatIf:$true exempts."""
    if name == "wi" or (len(name) >= 2 and name.startswith("wh") and "whatif".startswith(name)):
        if not has_colon:
            return True, True
        if val.strip().lower() in ("$true", "true", "1"):
            return True, True
        return True, False
    return False, False


def _is_ps_path_flag(name: str) -> bool:
    if name in ("p", "pa", "pat", "path", "lp", "pspath"):
        return True
    if len(name) >= 2 and ("path".startswith(name) or "literalpath".startswith(name)):
        return True
    return False


def _parse_cmd_style_delete_switches(raw_val: str) -> tuple[bool, bool]:
    """Check if raw_val is cmd-style delete switch(es) like /s, /q, /f, /p, /a:h, /s/q.

    Returns (is_cmd_switch, has_recurse_s).
    """
    if not raw_val.startswith("/") or len(raw_val) < 2:
        return False, False
    parts = [p for p in raw_val.split("/") if p]
    if not parts:
        return False, False
    has_s = False
    for part in parts:
        pl = part.lower()
        if pl == "s":
            has_s = True
        elif pl in ("q", "f", "p") or pl == "a" or pl.startswith("a:"):
            continue
        else:
            return False, False
    return True, has_s


def _collect_ps_list_args(args: list[lexer.Token], start: int) -> tuple[list[lexer.Token], int]:
    """Collect a PowerShell argument that may be comma-separated across adjacent tokens."""
    collected: list[lexer.Token] = []
    i = start
    expect_next = True
    while i < len(args) and expect_next:
        tok = args[i]
        if tok.raw.strip() == ",":
            i += 1
            continue
        for sub in lexer.expand_ps_target_tokens(tok):
            collected.append(sub)
        if (not tok.quoted) and tok.raw.rstrip().endswith(","):
            expect_next = True
            i += 1
            continue
        i += 1
        if i < len(args) and args[i].raw.strip() == ",":
            expect_next = True
            i += 1
        else:
            expect_next = False
    return collected, i


def _eval_ps_delete(
    seg: lexer.CommandSegment,
    base_cwd: str | None,
    base_unknown: bool,
    safe_roots: list[str],
    environ: dict[str, str],
) -> tuple[str, str, str] | None:
    cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
    is_cmd_alias = cmd in ("rmdir", "rd", "del", "erase")
    args = seg.tokens[1:]
    is_recurse = False
    is_whatif = False
    has_unknown_flag = False
    has_dynamic_flag_val = False
    targets: list[lexer.Token] = []

    i = 0
    positional_only = False
    while i < len(args):
        tok = args[i]
        tv = lexer.normalize_ps_param_dashes(tok.value)
        if not positional_only and tv == "--":
            positional_only = True
            i += 1
            continue
        if not positional_only and not tok.quoted and tok.raw.strip() == ",":
            i += 1
            continue
        if (
            is_cmd_alias
            and not positional_only
            and tv.startswith("/")
            and len(tv) >= 2
        ):
            is_sw, has_s = _parse_cmd_style_delete_switches(tv)
            if is_sw:
                if has_s:
                    is_recurse = True
                i += 1
                continue
        if not positional_only and tv.startswith("-") and len(tv) > 1:
            if tv.startswith("--"):
                tvl = tv.lower()
                if tvl == "--recursive":
                    is_recurse = True
                elif tvl not in _PS_POSIX_COMPAT_LONG:
                    has_unknown_flag = True
                i += 1
                continue
            body = tv[1:]
            name, sep, val = body.partition(":")
            name_l = name.lower()
            has_colon = bool(sep)

            m_rec, rec_val = _is_ps_recurse_flag(name_l, has_colon, val)
            if m_rec:
                is_recurse = rec_val
                if has_colon and val.strip().lower() not in _PS_BOOL_LITERAL_VALS:
                    has_dynamic_flag_val = True
                i += 1
                continue

            m_wi, wi_val = _is_ps_whatif_flag(name_l, has_colon, val)
            if m_wi:
                is_whatif = wi_val
                if has_colon and val.strip().lower() not in _PS_BOOL_LITERAL_VALS:
                    has_dynamic_flag_val = True
                i += 1
                continue

            if _is_ps_path_flag(name_l):
                if has_colon:
                    val_tok = lexer.split_ps_colon_value(tok)
                    if val_tok is not None:
                        targets.extend(lexer.expand_ps_target_tokens(val_tok))
                        if (not val_tok.quoted) and val_tok.raw.rstrip().endswith(",") and i + 1 < len(args):
                            more, next_i = _collect_ps_list_args(args, i + 1)
                            targets.extend(more)
                            i = next_i
                            continue
                        if i + 1 < len(args) and args[i + 1].raw.strip() == ",":
                            more, next_i = _collect_ps_list_args(args, i + 2)
                            targets.extend(more)
                            i = next_i
                            continue
                    else:
                        has_unknown_flag = True
                    i += 1
                else:
                    if i + 1 < len(args):
                        items, next_i = _collect_ps_list_args(args, i + 1)
                        targets.extend(items)
                        i = next_i
                    else:
                        has_unknown_flag = True
                        i += 1
                continue

            if name_l in _PS_VALUE_FLAGS:
                if has_colon:
                    val_tok = lexer.split_ps_colon_value(tok)
                    if val_tok is None or lexer.is_dynamic_token(val_tok, "ps"):
                        has_dynamic_flag_val = True
                    i += 1
                elif i + 1 < len(args):
                    if lexer.is_dynamic_token(args[i + 1], "ps"):
                        has_dynamic_flag_val = True
                    i += 2
                else:
                    has_unknown_flag = True
                    i += 1
                continue

            if _is_ps_known_bool_switch(name_l):
                if has_colon and val.strip().lower() not in _PS_BOOL_LITERAL_VALS:
                    has_dynamic_flag_val = True
                i += 1
                continue

            # Unknown option -> NEVER issue verified_delete_safe=True.
            # For `rm`, any unknown alphabetic short-option bundle containing r/R (e.g. -rZ, -rx)
            # is conservatively treated as recursive (matches GNU/POSIX rm short-cluster semantics).
            has_unknown_flag = True
            if (
                cmd == "rm"
                and not has_colon
                and body.isalpha()
                and ("r" in body or "R" in body)
            ):
                is_recurse = True
            i += 1
            continue

        # Skip splat token itself (handled via seg.has_splat)
        if not tok.quoted and tok.value.startswith("@") and len(tok.value) > 1 and (tok.value[1].isalpha() or tok.value[1] == "_"):
            i += 1
            continue

        items, next_i = _collect_ps_list_args(args, i)
        targets.extend(items)
        i = next_i

    all_targets_static = bool(targets) and not any(lexer.is_dynamic_token(t, "ps") for t in targets)

    if is_whatif and not seg.has_splat:
        if (
            not seg.has_pipe_in
            and not has_unknown_flag
            and not has_dynamic_flag_val
            and all_targets_static
        ):
            seg.verified_delete_safe = True
        return None
    if not is_recurse and not seg.has_splat:
        if (
            not seg.has_pipe_in
            and not has_unknown_flag
            and not has_dynamic_flag_val
            and all_targets_static
        ):
            seg.verified_delete_safe = True
        return None

    best: tuple[str, str, str] | None = None
    if seg.has_splat:
        best = _pick_stricter(best, _assess_to_hit("unresolved"))

    if not targets:
        best = _pick_stricter(best, _assess_to_hit("unresolved"))
        return best

    for tgt in targets:
        res = paths.assess_delete_target(
            tgt.value,
            base_cwd=base_cwd,
            base_unknown=base_unknown,
            after_cd=seg.after_cd,
            safe_roots=safe_roots,
            environ=environ,
            shell="ps",
            quoted_single=(tgt.quote_char == "'"),
            quoted=tgt.quoted,
        )
        best = _pick_stricter(best, _assess_to_hit(res.kind))
    if (
        best is None
        and not seg.has_splat
        and not seg.has_pipe_in
        and not has_unknown_flag
        and not has_dynamic_flag_val
        and bool(targets)
    ):
        seg.verified_delete_safe = True
    return best


def _eval_cmd_delete(
    seg: lexer.CommandSegment,
    base_cwd: str | None,
    base_unknown: bool,
    safe_roots: list[str],
    environ: dict[str, str],
) -> tuple[str, str, str] | None:
    cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
    is_rmdir = cmd in _CMD_RMDIR_CMDS
    args = seg.tokens[1:]
    is_recurse = False
    has_unknown_flag = False
    targets: list[lexer.Token] = []

    for tok in args:
        v = tok.value
        vl = v.lower()
        if v.startswith("/"):
            is_sw, has_s = _parse_cmd_style_delete_switches(v)
            if is_sw:
                if has_s:
                    is_recurse = True
                continue
            if "/" not in v[1:]:
                if vl == "/s":
                    is_recurse = True
                elif vl == "/q":
                    pass
                elif not is_rmdir and (vl in ("/p", "/f", "/a") or vl.startswith("/a:")):
                    pass
                else:
                    has_unknown_flag = True
                continue
        if v.strip():
            targets.append(tok)

    if not is_recurse:
        if (
            not seg.has_pipe_in
            and not has_unknown_flag
            and bool(targets)
            and not _has_dynamic_arg(targets, "cmd")
        ):
            seg.verified_delete_safe = True
        return None

    if not targets:
        return _assess_to_hit("unresolved")

    best: tuple[str, str, str] | None = None
    for tgt in targets:
        res = paths.assess_delete_target(
            tgt.value,
            base_cwd=base_cwd,
            base_unknown=base_unknown,
            after_cd=seg.after_cd,
            safe_roots=safe_roots,
            environ=environ,
            shell="cmd",
            quoted_single=False,
        )
        best = _pick_stricter(best, _assess_to_hit(res.kind))
    if best is None and not seg.has_pipe_in and not has_unknown_flag and bool(targets):
        seg.verified_delete_safe = True
    return best


def _eval_posix_rm(
    seg: lexer.CommandSegment,
    base_cwd: str | None,
    base_unknown: bool,
    safe_roots: list[str],
    environ: dict[str, str],
) -> tuple[str, str, str] | None:
    args = seg.tokens[1:]
    is_recurse = False
    has_unknown_flag = False
    targets: list[lexer.Token] = []
    positional_only = False

    for tok in args:
        v = tok.value
        if not positional_only and v == "--":
            positional_only = True
            continue
        if not positional_only and v.startswith("-") and len(v) > 1:
            if v.startswith("--"):
                vl = v.lower()
                if vl == "--recursive":
                    is_recurse = True
                elif "=" in vl:
                    if vl.split("=", 1)[0] not in _POSIX_RM_LONG_EQ:
                        has_unknown_flag = True
                elif vl not in _POSIX_RM_LONG_BOOL:
                    has_unknown_flag = True
            else:
                flags = v[1:]
                if "r" in flags or "R" in flags:
                    is_recurse = True
                if not all(ch in _POSIX_RM_SHORT_CHARS for ch in flags):
                    has_unknown_flag = True
            continue
        if v.strip():
            targets.append(tok)

    if not is_recurse:
        if (
            not seg.has_pipe_in
            and not has_unknown_flag
            and bool(targets)
            and not _has_dynamic_arg(targets, "posix")
        ):
            seg.verified_delete_safe = True
        return None

    if not targets:
        return _assess_to_hit("unresolved")

    best: tuple[str, str, str] | None = None
    for tgt in targets:
        res = paths.assess_delete_target(
            tgt.value,
            base_cwd=base_cwd,
            base_unknown=base_unknown,
            after_cd=seg.after_cd,
            safe_roots=safe_roots,
            environ=environ,
            shell="posix",
            quoted_single=(tgt.quote_char == "'"),
        )
        best = _pick_stricter(best, _assess_to_hit(res.kind))
    if best is None and not seg.has_pipe_in and not has_unknown_flag and bool(targets):
        seg.verified_delete_safe = True
    return best


def _eval_robocopy(
    seg: lexer.CommandSegment,
    base_cwd: str | None,
    base_unknown: bool,
    safe_roots: list[str],
    environ: dict[str, str],
) -> tuple[str, str, str] | None:
    args = seg.tokens[1:]
    has_destructive_flag = False
    has_unknown_flag = False
    positionals: list[lexer.Token] = []

    for tok in args:
        v = tok.value
        vl = v.lower()
        if vl.startswith("-") or (vl.startswith("/") and "/" not in vl[1:]):
            sw = vl[1:]
            if sw in ("mir", "purge"):
                has_destructive_flag = True
            elif sw in ("xd", "xf"):
                if len(positionals) < 2:
                    has_unknown_flag = True
            elif sw in _ROBOCOPY_KNOWN_SWITCHES or sw.startswith(_ROBOCOPY_KNOWN_PREFIXES):
                pass
            else:
                has_unknown_flag = True
            continue
        if not tok.quoted and v.startswith("@") and len(v) > 1 and (v[1].isalpha() or v[1] == "_"):
            continue
        if v.strip():
            positionals.append(tok)

    if not has_destructive_flag and not seg.has_splat:
        if (
            not seg.has_pipe_in
            and not has_unknown_flag
            and len(positionals) >= 2
            and not _has_dynamic_arg(args, seg.shell)
        ):
            seg.verified_delete_safe = True
        return None

    best: tuple[str, str, str] | None = None
    if seg.has_splat:
        best = _pick_stricter(best, _assess_to_hit("unresolved"))

    if len(positionals) < 2:
        if has_destructive_flag:
            best = _pick_stricter(best, _assess_to_hit("unresolved"))
        return best

    dst = positionals[1]
    res = paths.assess_delete_target(
        dst.value,
        base_cwd=base_cwd,
        base_unknown=base_unknown,
        after_cd=seg.after_cd,
        safe_roots=safe_roots,
        environ=environ,
        shell=seg.shell,
        quoted_single=(dst.quote_char == "'" and seg.shell == "ps"),
    )
    final = _pick_stricter(best, _assess_to_hit(res.kind))
    if (
        final is None
        and not seg.has_splat
        and not seg.has_pipe_in
        and not has_unknown_flag
        and not lexer.is_dynamic_token(positionals[0], seg.shell)
    ):
        seg.verified_delete_safe = True
    return final


def evaluate(
    plan: lexer.ExpandedPlan,
    unit_base: str | None,
    unit_unknown: bool,
    safe_roots: list[str],
    environ: dict[str, str],
) -> tuple[str, str, str] | None:
    """Evaluate all recursive deletion rules across an ExpandedPlan and return the strictest hit."""
    best: tuple[str, str, str] | None = None

    if plan.depth_exceeded_delete:
        best = _pick_stricter(best, _assess_to_hit("unresolved"))

    for seg in plan.segments:
        if not seg.tokens:
            continue
        cmd = lexer.normalize_cmd_name(seg.tokens[0].value)
        eff_base, eff_unknown = _resolve_effective_base(
            seg.cwd_override, unit_base, unit_unknown, environ
        )

        hit: tuple[str, str, str] | None = None
        if cmd == "robocopy":
            hit = _eval_robocopy(seg, eff_base, eff_unknown, safe_roots, environ)
        elif seg.shell == "ps" and cmd in _PS_DELETE_CMDS:
            hit = _eval_ps_delete(seg, eff_base, eff_unknown, safe_roots, environ)
        elif seg.shell == "cmd" and (cmd in _CMD_RMDIR_CMDS or cmd in _CMD_DEL_CMDS):
            hit = _eval_cmd_delete(seg, eff_base, eff_unknown, safe_roots, environ)
        elif seg.shell == "posix" and cmd == "rm":
            hit = _eval_posix_rm(seg, eff_base, eff_unknown, safe_roots, environ)

        best = _pick_stricter(best, hit)

    inline_seg_status: dict[int, tuple[lexer.CommandSegment, bool]] = {}
    for idel in plan.inline_deletes:
        eff_base, eff_unknown = _resolve_effective_base(
            idel.cwd_override, unit_base, unit_unknown, environ
        )
        idel_safe = True
        if idel.unresolved or not idel.targets:
            idel_safe = False
            best = _pick_stricter(best, _assess_to_hit("unresolved"))
        for tgt in idel.targets:
            res = paths.assess_delete_target(
                tgt,
                base_cwd=eff_base,
                base_unknown=eff_unknown,
                after_cd=idel.after_cd,
                safe_roots=safe_roots,
                environ=environ,
                shell=idel.shell,
                quoted_single=False,
            )
            hit_t = _assess_to_hit(res.kind)
            if hit_t is not None:
                idel_safe = False
            best = _pick_stricter(best, hit_t)
        if idel.source_seg is not None:
            sid = id(idel.source_seg)
            prev_entry = inline_seg_status.get(sid)
            if prev_entry is None:
                inline_seg_status[sid] = (idel.source_seg, idel_safe)
            else:
                inline_seg_status[sid] = (idel.source_seg, prev_entry[1] and idel_safe)

    for src_seg, all_safe in inline_seg_status.values():
        if all_safe and not src_seg.has_splat and not src_seg.has_pipe_in:
            src_seg.verified_delete_safe = True

    return best
