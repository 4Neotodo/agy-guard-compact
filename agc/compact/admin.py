"""Administrative CLI backing Set-AgcChannel.ps1 and Get-AgcStatus.ps1.

All writes to channels.json / state.json go through lock.py and state.py's atomic
write protocol. The `status` subcommand is strictly read-only.

Supports both direct isolated invocation (`python -I -B <root>\\agc\\compact\\admin.py ...`)
and module invocation (`python -B -m agc.compact.admin ...`).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import ntpath
import os
import socket
import sys
from typing import Any

_PLUGIN_ROOT = ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))
if _PLUGIN_ROOT and _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from agc.common import env as agc_env  # noqa: E402
from agc.common import log as agc_log  # noqa: E402
from agc.compact import channels, discover, enabled, lock as lock_mod, state as state_mod, store  # noqa: E402


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _emit_json(obj: dict[str, Any]) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _parse_delta_types(raw: str | None) -> list[str]:
    if not raw:
        return list(channels.DEFAULT_EXPECTED_DELTA_TYPES)
    items = [p.strip() for p in raw.split(",") if p.strip()]
    for item in items:
        upper = item.upper()
        if upper in channels.FORBIDDEN_DELTA_TYPES or "TOOL" in upper:
            raise ValueError(f"Forbidden step type in expectedDeltaTypes: {item}")
    allowed = sorted(channels.sanitize_expected_delta_types(items))
    return allowed


def _cmd_record_baseline(args: argparse.Namespace, env: dict[str, str]) -> int:
    app_dir = args.app_dir.strip()
    cid = args.cid.strip()
    if app_dir not in discover.STANDARD_APP_DIRS:
        _emit_json({"ok": False, "error": f"Unsupported appDir: {app_dir}"})
        return 2

    gdir = agc_env.gemini_dir(env)
    store_root = ntpath.join(gdir, app_dir)
    tx_path = store.transcript_path_for(store_root, cid)
    baseline = store.read_transcript_baseline(tx_path)
    if baseline is None:
        _emit_json({"ok": False, "error": f"Unable to read transcript baseline: {tx_path}"})
        return 2
    last_idx, file_size = baseline

    record = {
        "appDir": app_dir,
        "cid": cid,
        "baselineLastStepIndex": last_idx,
        "baselineFileSize": file_size,
        "recordedAt": _utc_now_iso(),
    }
    if args.dry_run:
        _emit_json({"ok": True, "dryRun": True, "baseline": record})
        return 0

    with lock_mod.FileLock(environ=env) as fl:
        if not fl.acquired:
            _emit_json({"ok": False, "error": "Global lock is busy"})
            return 1
        ch_data = state_mod.load_channels(env)
        ch_data["baselines"][state_mod.make_compacted_key(app_dir, cid)] = record
        state_mod.save_channels(ch_data, env)

    _emit_json({"ok": True, "baseline": record})
    return 0


def _verify_m1_evidence(
    tx_path: str,
    baseline_rec: dict[str, Any] | None,
    expected_delta_types: list[str],
) -> tuple[bool, str]:
    if not os.path.isfile(tx_path):
        return False, f"Transcript not found: {tx_path}"

    if isinstance(baseline_rec, dict) and isinstance(
        baseline_rec.get("baselineLastStepIndex"), int
    ):
        base_idx = baseline_rec["baselineLastStepIndex"]
        base_size = int(baseline_rec.get("baselineFileSize") or 0)
        res = store.read_steps_after(tx_path, base_idx, base_size)
        if not res.ok:
            return False, f"Unable to read delta after baseline ({res.reason})"
        verdict, detail = channels.evaluate_delta(res.steps, expected_delta_types)
        if verdict != "candidate_ok":
            return False, f"M1 delta verification failed ({detail})"
        return True, "baseline_delta_verified"

    # Without pre-recorded baseline: inspect full tail after the last '/compact' USER_INPUT
    res = store.read_steps_after(tx_path, -1, 0)
    if not res.ok or not res.steps:
        return False, f"Unable to read transcript ({res.reason})"
    last_compact_pos = -1
    for i, st in enumerate(res.steps):
        if st.get("type") == "USER_INPUT" and store.is_exact_compact_command(st.get("content")):
            last_compact_pos = i
    if last_compact_pos < 0:
        # Check if there is any trailing CHECKPOINT without subsequent model reply/tool call
        last_cp_pos = -1
        for i, st in enumerate(res.steps):
            if st.get("type") == "CHECKPOINT":
                last_cp_pos = i
        if last_cp_pos < 0:
            return False, "No CHECKPOINT step found in verified conversation"
        tail_steps = res.steps[last_cp_pos:]
    else:
        tail_steps = res.steps[last_compact_pos:]

    verdict, detail = channels.evaluate_delta(tail_steps, expected_delta_types)
    if verdict != "candidate_ok":
        return False, f"M1 verification failed ({detail})"
    return True, "tail_checkpoint_verified"


def _cmd_enable_channel(args: argparse.Namespace, env: dict[str, str]) -> int:
    app_dir = args.app_dir.strip()
    cid = args.verified_conversation.strip()
    if app_dir not in discover.STANDARD_APP_DIRS:
        _emit_json({"ok": False, "error": f"Unsupported appDir: {app_dir}"})
        return 2
    if not cid:
        _emit_json({"ok": False, "error": "--verified-conversation is required"})
        return 2

    try:
        expected_types = _parse_delta_types(args.expected_delta_types)
    except ValueError as exc:
        _emit_json({"ok": False, "error": str(exc)})
        return 2

    try:
        agy_bin = discover.discover_agy_bin(env)
    except RuntimeError as exc:
        _emit_json({"ok": False, "error": str(exc)})
        return 2
    if not agy_bin:
        _emit_json({"ok": False, "error": "agy executable not found"})
        return 2
    agy_ver = discover.get_agy_version(agy_bin, env)
    if not agy_ver:
        _emit_json({"ok": False, "error": "Unable to determine agy --version"})
        return 2

    ls_ver: str | None = None
    if app_dir == "antigravity":
        ls_ver = discover.get_desktop_ls_version(env)
        if not ls_ver:
            _emit_json(
                {
                    "ok": False,
                    "error": "Desktop antigravity requires detectable lsVersion (or AGC_LS_VERSION)",
                }
            )
            return 2

    gdir = agc_env.gemini_dir(env)
    store_root = ntpath.join(gdir, app_dir)
    tx_path = store.transcript_path_for(store_root, cid)

    with lock_mod.FileLock(environ=env) as fl:
        if not fl.acquired:
            _emit_json({"ok": False, "error": "Global lock is busy"})
            return 1
        ch_data = state_mod.load_channels(env)
        baseline_rec = ch_data.get("baselines", {}).get(state_mod.make_compacted_key(app_dir, cid))
        ok_m1, m1_reason = _verify_m1_evidence(tx_path, baseline_rec, expected_types)
        if not ok_m1:
            _emit_json({"ok": False, "error": m1_reason})
            return 2

        entry = {
            "channel": "acp",
            "appDir": app_dir,
            "agyVersion": agy_ver,
            "lsVersion": ls_ver,
            "host": socket.gethostname(),
            "verifiedAt": _utc_now_iso(),
            "verifiedConversation": cid,
            "expectedDeltaTypes": expected_types,
            "enabled": True,
        }
        if args.dry_run:
            _emit_json({"ok": True, "dryRun": True, "verification": m1_reason, "entry": entry})
            return 0

        ch_data["channels"][app_dir] = entry
        state_mod.save_channels(ch_data, env)

    _emit_json({"ok": True, "verification": m1_reason, "entry": entry})
    return 0


def _cmd_disable_channel(args: argparse.Namespace, env: dict[str, str]) -> int:
    app_dir = args.app_dir.strip()
    if app_dir not in discover.STANDARD_APP_DIRS:
        _emit_json({"ok": False, "error": f"Unsupported appDir: {app_dir}"})
        return 2

    if args.dry_run:
        _emit_json({"ok": True, "dryRun": True, "appDir": app_dir, "enabled": False})
        return 0

    with lock_mod.FileLock(environ=env) as fl:
        if not fl.acquired:
            _emit_json({"ok": False, "error": "Global lock is busy"})
            return 1
        ch_data = state_mod.load_channels(env)
        entry = ch_data["channels"].get(app_dir)
        if not isinstance(entry, dict):
            entry = {"channel": "acp", "appDir": app_dir}
            ch_data["channels"][app_dir] = entry
        entry["enabled"] = False
        if args.reason:
            entry["disabledReason"] = args.reason
        state_mod.save_channels(ch_data, env)

    _emit_json({"ok": True, "appDir": app_dir, "enabled": False})
    return 0


def _cmd_resolve(args: argparse.Namespace, env: dict[str, str]) -> int:
    cid = (args.cid or "").strip()
    app_dir = (args.app_dir or "").strip()

    if args.dry_run:
        _emit_json(
            {
                "ok": True,
                "dryRun": True,
                "cid": cid,
                "appDir": app_dir,
                "resetCorrupt": bool(args.reset_corrupt),
                "reEnableHealth": bool(args.re_enable_health),
            }
        )
        return 0

    with lock_mod.FileLock(environ=env) as fl:
        if not fl.acquired:
            _emit_json({"ok": False, "error": "Global lock is busy"})
            return 1

        if args.reset_corrupt:
            st_path = state_mod.state_file_path(env)
            if os.path.exists(st_path):
                backup = f"{st_path}.corrupt.{int(datetime.now(timezone.utc).timestamp())}"
                os.replace(st_path, backup)
            fresh = state_mod.default_state()
            state_mod.save_state(fresh, env)
            _emit_json({"ok": True, "resetCorrupt": True})
            return 0

        try:
            state = state_mod.load_state(env)
        except state_mod.StateCorruptError as exc:
            _emit_json({"ok": False, "error": f"state.json is corrupt; pass --reset-corrupt after review ({exc})"})
            return 2

        resolved_keys: list[str] = []
        if cid:
            for key, rec in state.get("compacted", {}).items():
                if not isinstance(rec, dict) or rec.get("status") != "unresolved":
                    continue
                if app_dir:
                    if key != state_mod.make_compacted_key(app_dir, cid):
                        continue
                else:
                    if not key.endswith(f":{cid}"):
                        continue
                rec["status"] = "resolved"
                rec["resolvedAt"] = _utc_now_iso()
                resolved_keys.append(key)

        remaining_unresolved = sum(
            1
            for rec in state.get("compacted", {}).values()
            if isinstance(rec, dict) and rec.get("status") == "unresolved"
        )
        acp_health = state["channelHealth"]["acp"]
        if args.re_enable_health or (resolved_keys and remaining_unresolved == 0):
            acp_health["disabled"] = False
            acp_health["consecutiveErrors"] = 0
            acp_health["reason"] = ""

        state_mod.save_state(state, env)

    _emit_json(
        {
            "ok": True,
            "resolvedKeys": resolved_keys,
            "remainingUnresolved": remaining_unresolved,
            "channelDisabled": bool(acp_health.get("disabled")),
        }
    )
    return 0


def _read_tail_log_lines(log_path: str, max_lines: int = 20) -> list[str]:
    if not os.path.isfile(log_path):
        return []
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


def _cmd_status(args: argparse.Namespace, env: dict[str, str]) -> int:
    """Strictly read-only status snapshot (creates no files or directories)."""
    root = args.plugin_root.strip() if args.plugin_root else _PLUGIN_ROOT
    gdir = agc_env.gemini_dir(env)
    sdir = agc_env.state_dir(env)

    is_en, en_reason = enabled.is_compact_enabled(
        plugin_root=root,
        environ=env,
        log_enabled=False,
    )

    agy_bin: str | None = None
    agy_ver: str | None = None
    agy_error = ""
    try:
        agy_bin = discover.discover_agy_bin(env)
        if agy_bin:
            agy_ver = discover.get_agy_version(agy_bin, env)
    except Exception as exc:
        agy_error = str(exc)

    ls_ver = discover.get_desktop_ls_version(env)

    state_status = "missing"
    state_obj: dict[str, Any] = state_mod.default_state()
    st_path = state_mod.state_file_path(env)
    if os.path.exists(st_path):
        try:
            state_obj = state_mod.load_state(env)
            state_status = "ok"
        except state_mod.StateCorruptError:
            state_status = "corrupt"

    channels_status = "missing"
    channels_obj: dict[str, Any] = state_mod.default_channels()
    ch_path = state_mod.channels_file_path(env)
    if os.path.exists(ch_path):
        try:
            channels_obj = state_mod.load_channels(env)
            channels_status = "ok"
        except state_mod.ChannelsCorruptError:
            channels_status = "corrupt"

    version_cache: dict[str, str | None] = {
        "agy_bin": agy_bin,
        "agy_version": agy_ver,
        "ls_version": ls_ver,
    }
    stores = discover.discover_stores(env)
    idle_tokens = agc_env.int_env("AGC_IDLE_TOKENS", agc_env.DEFAULT_IDLE_TOKENS, env)
    store_summaries: list[dict[str, Any]] = []
    pending_threshold_count = 0

    for st in stores:
        eff_status, eff_reason, _ = channels.resolve_channel_eligibility(
            st.app_dir,
            st.channel,
            state_obj,
            channels_obj,
            env,
            version_cache=version_cache,
        )
        rows = store.query_store_candidates(st, timeout=1.0, environ=env, log_enabled=False)
        above_threshold = 0
        for row in rows:
            tx = store.transcript_path_for(row.store_root, row.conversation_id)
            analysis = store.analyze_transcript(tx)
            if analysis.compactable and idle_tokens > 0 and analysis.tokens >= idle_tokens:
                above_threshold += 1
        if eff_status == "pending_manual":
            pending_threshold_count += above_threshold
        store_summaries.append(
            {
                "appDir": st.app_dir,
                "storeRoot": st.store_root,
                "effectiveChannel": eff_status,
                "reason": eff_reason,
                "idleCandidates": len(rows),
                "aboveIdleThreshold": above_threshold,
            }
        )

    compacted = state_obj.get("compacted", {})
    unresolved_count = sum(
        1 for rec in compacted.values() if isinstance(rec, dict) and rec.get("status") == "unresolved"
    )
    pending_manual_recorded = sum(
        1
        for rec in compacted.values()
        if isinstance(rec, dict) and rec.get("status") == "pending_manual"
    )

    log_path = ntpath.join(sdir, "logs", "agc.log")
    out = {
        "ok": True,
        "pluginRoot": root,
        "geminiDir": gdir,
        "stateDir": sdir,
        "compactEnabled": is_en,
        "compactEnabledReason": en_reason,
        "agyBin": agy_bin,
        "agyVersion": agy_ver,
        "agyError": agy_error,
        "lsVersion": ls_ver,
        "stateStatus": state_status,
        "channelsStatus": channels_status,
        "inFlight": state_obj.get("inFlight"),
        "channelHealth": state_obj.get("channelHealth"),
        "channels": channels_obj.get("channels", {}),
        "unresolvedCount": unresolved_count,
        "pendingManualRecordedCount": pending_manual_recorded,
        "pendingManualThresholdCount": pending_threshold_count,
        "stores": store_summaries,
        "recentLogs": _read_tail_log_lines(log_path, max_lines=20),
    }
    _emit_json(out)
    return 0


def main(argv: list[str] | None = None, environ: dict[str, str] | None = None) -> int:
    env = dict(os.environ) if environ is None else dict(environ)
    parser = argparse.ArgumentParser(prog="agc.compact.admin")
    sub = parser.add_subparsers(dest="command", required=True)

    p_base = sub.add_parser("record-baseline")
    p_base.add_argument("--app-dir", required=True)
    p_base.add_argument("--cid", required=True)
    p_base.add_argument("--dry-run", action="store_true")

    p_en = sub.add_parser("enable-channel")
    p_en.add_argument("--app-dir", required=True)
    p_en.add_argument("--verified-conversation", required=True)
    p_en.add_argument("--expected-delta-types", default="")
    p_en.add_argument("--dry-run", action="store_true")

    p_dis = sub.add_parser("disable-channel")
    p_dis.add_argument("--app-dir", required=True)
    p_dis.add_argument("--reason", default="")
    p_dis.add_argument("--dry-run", action="store_true")

    p_res = sub.add_parser("resolve")
    p_res.add_argument("--cid", default="")
    p_res.add_argument("--app-dir", default="")
    p_res.add_argument("--re-enable-health", action="store_true")
    p_res.add_argument("--reset-corrupt", action="store_true")
    p_res.add_argument("--dry-run", action="store_true")

    p_st = sub.add_parser("status")
    p_st.add_argument("--plugin-root", default="")

    args = parser.parse_args(argv)
    if args.command == "record-baseline":
        return _cmd_record_baseline(args, env)
    if args.command == "enable-channel":
        return _cmd_enable_channel(args, env)
    if args.command == "disable-channel":
        return _cmd_disable_channel(args, env)
    if args.command == "resolve":
        return _cmd_resolve(args, env)
    if args.command == "status":
        return _cmd_status(args, env)
    return 2


if __name__ == "__main__":
    rc = main(sys.argv[1:])
    agc_log.close_loggers()
    raise SystemExit(rc)
