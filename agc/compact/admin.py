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
import math
import ntpath
import os
import secrets
import socket
import sys
import time
from typing import Any

_PLUGIN_ROOT = ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))
if _PLUGIN_ROOT and _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from agc.common import env as agc_env  # noqa: E402
from agc.common import log as agc_log  # noqa: E402
from agc.common import winpath  # noqa: E402
from agc.compact import channels, discover, enabled, lock as lock_mod, state as state_mod, store  # noqa: E402


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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


def _is_valid_sha256_hex(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip().lower()
    if len(s) != 64:
        return False
    return all(c in "0123456789abcdef" for c in s)


def _cmd_record_baseline(args: argparse.Namespace, env: dict[str, str]) -> int:
    app_dir = args.app_dir.strip()
    cid = args.cid.strip()
    if app_dir not in discover.STANDARD_APP_DIRS:
        _emit_json({"ok": False, "error": f"Unsupported appDir: {app_dir}"})
        return 2
    if not cid:
        _emit_json({"ok": False, "error": "--cid is required"})
        return 2
    if not store.is_valid_conversation_id(cid):
        _emit_json({"ok": False, "error": f"Invalid single-segment conversation id: {cid}"})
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
                    "error": "Desktop antigravity requires detectable PE lsVersion",
                }
            )
            return 2

    host = (socket.gethostname() or "").strip()
    if not host:
        _emit_json({"ok": False, "error": "Unable to determine local hostname"})
        return 2

    gdir = winpath.normalize(agc_env.gemini_dir(env))
    store_root = winpath.normalize(ntpath.join(gdir, app_dir))
    try:
        tx_path = store.transcript_path_for(store_root, cid)
    except ValueError as exc:
        _emit_json({"ok": False, "error": str(exc)})
        return 2
    ok_tx, tx_reason = store.is_transcript_within_store(store_root, cid, tx_path)
    if not ok_tx:
        _emit_json({"ok": False, "error": f"Transcript path outside store ({tx_reason})"})
        return 2
    snap = store.read_transcript_baseline_snapshot(tx_path)
    if snap is None:
        _emit_json({"ok": False, "error": f"Unable to read transcript baseline: {tx_path}"})
        return 2

    record = {
        "appDir": app_dir,
        "cid": cid,
        "storeRoot": store_root,
        "geminiDir": gdir,
        "host": host,
        "agyVersion": agy_ver,
        "lsVersion": ls_ver,
        "baselineLastStepIndex": snap.last_step_index,
        "baselineFileSize": snap.file_size,
        "baselinePrefixSha256": snap.prefix_sha256,
        "recordedAt": _utc_now_iso(),
        "consumed": False,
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
    *,
    tx_path: str,
    app_dir: str,
    cid: str,
    store_root: str,
    host: str,
    agy_ver: str,
    ls_ver: str | None,
    baseline_rec: dict[str, Any] | None,
    expected_delta_types: list[str],
    effective_reset_at: float | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Strictly validate one-time M1 baseline binding, continuity, and post-baseline delta."""
    if not store.is_valid_conversation_id(cid):
        return False, "Invalid single-segment conversation id", {}
    ok_tx, tx_reason = store.is_transcript_within_store(store_root, cid, tx_path)
    if not ok_tx:
        return False, f"Transcript path escapes store ({tx_reason})", {}
    if not os.path.isfile(tx_path):
        return False, f"Transcript not found: {tx_path}", {}

    if not isinstance(baseline_rec, dict):
        return (
            False,
            "Missing one-time M1 baseline record; run record-baseline before M1 compaction",
            {},
        )

    if baseline_rec.get("consumed") is True:
        return (
            False,
            "One-time M1 baseline has already been consumed; record a fresh baseline",
            {},
        )

    if baseline_rec.get("appDir") != app_dir or baseline_rec.get("cid") != cid:
        return False, "Baseline appDir/cid binding mismatch", {}

    rec_host = baseline_rec.get("host")
    if (
        not isinstance(rec_host, str)
        or not rec_host.strip()
        or not host.strip()
        or rec_host.strip().lower() != host.strip().lower()
    ):
        return False, "Baseline host mismatch", {}

    rec_store_root = baseline_rec.get("storeRoot")
    if (
        not isinstance(rec_store_root, str)
        or not rec_store_root.strip()
        or not winpath.is_same_path(rec_store_root, store_root)
    ):
        return False, "Baseline store root mismatch", {}

    rec_agy_ver = baseline_rec.get("agyVersion")
    if not isinstance(rec_agy_ver, str) or not rec_agy_ver.strip() or rec_agy_ver != agy_ver:
        return False, "Baseline agyVersion mismatch", {}

    if app_dir == "antigravity":
        rec_ls_ver = baseline_rec.get("lsVersion")
        if (
            not isinstance(rec_ls_ver, str)
            or not rec_ls_ver.strip()
            or not ls_ver
            or rec_ls_ver != ls_ver
        ):
            return False, "Baseline lsVersion mismatch", {}

    base_idx = baseline_rec.get("baselineLastStepIndex")
    base_size = baseline_rec.get("baselineFileSize")
    base_sha = baseline_rec.get("baselinePrefixSha256")
    rec_at = baseline_rec.get("recordedAt")
    base_rec_ts = store.parse_timestamp(rec_at) if isinstance(rec_at, str) and rec_at.strip() else None
    if (
        not isinstance(base_idx, int)
        or isinstance(base_idx, bool)
        or base_idx < 0
        or not isinstance(base_size, int)
        or isinstance(base_size, bool)
        or base_size <= 0
        or not _is_valid_sha256_hex(base_sha)
        or base_rec_ts is None
        or not math.isfinite(base_rec_ts)
        or base_rec_ts <= 0.0
    ):
        return False, "Invalid baseline continuity metadata", {}

    if effective_reset_at is not None and base_rec_ts <= effective_reset_at:
        return (
            False,
            "One-time M1 baseline predates state corrupt reset; record a fresh baseline",
            {},
        )

    res = store.read_steps_after(
        tx_path,
        base_idx,
        base_size,
        baseline_prefix_sha256=str(base_sha),
    )
    if not res.ok:
        return False, f"Unable to verify delta after baseline ({res.reason})", {}

    verdict, detail = channels.evaluate_delta(
        res.steps,
        expected_delta_types,
        baseline_step_index=base_idx,
    )
    if verdict != "candidate_ok":
        return False, f"M1 delta verification failed ({detail})", {}

    checkpoint_steps = [
        st["step_index"]
        for st in res.steps
        if isinstance(st, dict)
        and st.get("type") == "CHECKPOINT"
        and isinstance(st.get("step_index"), int)
        and not isinstance(st.get("step_index"), bool)
    ]
    if not checkpoint_steps:
        return False, "M1 delta missing indexed CHECKPOINT", {}
    verified_step_idx = max(checkpoint_steps)
    if verified_step_idx <= base_idx:
        return False, "M1 verified CHECKPOINT step_index must exceed baselineStepIndex", {}

    return (
        True,
        "baseline_delta_verified",
        {
            "baselineStepIndex": base_idx,
            "baselineFileSize": base_size,
            "baselinePrefixSha256": str(base_sha).strip().lower(),
            "baselineRecordedAt": str(rec_at).strip(),
            "verifiedStepIndex": verified_step_idx,
        },
    )


def _cmd_enable_channel(args: argparse.Namespace, env: dict[str, str]) -> int:
    app_dir = args.app_dir.strip()
    cid = args.verified_conversation.strip()
    if app_dir not in discover.STANDARD_APP_DIRS:
        _emit_json({"ok": False, "error": f"Unsupported appDir: {app_dir}"})
        return 2
    if not cid:
        _emit_json({"ok": False, "error": "--verified-conversation is required"})
        return 2
    if not store.is_valid_conversation_id(cid):
        _emit_json({"ok": False, "error": f"Invalid single-segment verifiedConversation: {cid}"})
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
                    "error": "Desktop antigravity requires detectable PE lsVersion",
                }
            )
            return 2

    host = (socket.gethostname() or "").strip()
    if not host:
        _emit_json({"ok": False, "error": "Unable to determine local hostname"})
        return 2

    gdir = winpath.normalize(agc_env.gemini_dir(env))
    store_root = winpath.normalize(ntpath.join(gdir, app_dir))
    try:
        tx_path = store.transcript_path_for(store_root, cid)
    except ValueError as exc:
        _emit_json({"ok": False, "error": str(exc)})
        return 2
    ok_tx, tx_reason = store.is_transcript_within_store(store_root, cid, tx_path)
    if not ok_tx:
        _emit_json({"ok": False, "error": f"Transcript path outside store ({tx_reason})"})
        return 2

    with lock_mod.FileLock(environ=env) as fl:
        if not fl.acquired:
            _emit_json({"ok": False, "error": "Global lock is busy"})
            return 1
        ch_data = state_mod.load_channels(env)
        st_for_reset: dict[str, Any] | None = None
        if os.path.exists(state_mod.state_file_path(env)):
            try:
                st_for_reset = state_mod.load_state(env)
            except state_mod.StateCorruptError:
                st_for_reset = None
        prev_ch_entry = ch_data.get("channels", {}).get(app_dir)
        ok_rst, effective_reset_at = channels._extract_effective_reset_at(
            st_for_reset,
            ch_data,
            prev_ch_entry if isinstance(prev_ch_entry, dict) else None,
        )
        if not ok_rst:
            _emit_json({"ok": False, "error": "Invalid resetAt timestamp in persisted state/channels"})
            return 2

        baseline_key = state_mod.make_compacted_key(app_dir, cid)
        baseline_rec = ch_data.get("baselines", {}).get(baseline_key)
        ok_m1, m1_reason, evidence = _verify_m1_evidence(
            tx_path=tx_path,
            app_dir=app_dir,
            cid=cid,
            store_root=store_root,
            host=host,
            agy_ver=agy_ver,
            ls_ver=ls_ver,
            baseline_rec=baseline_rec,
            expected_delta_types=expected_types,
            effective_reset_at=effective_reset_at,
        )
        if not ok_m1:
            _emit_json({"ok": False, "error": m1_reason})
            return 2

        now_iso = _utc_now_iso()
        entry = {
            "channel": "acp",
            "appDir": app_dir,
            "storeRoot": store_root,
            "agyVersion": agy_ver,
            "lsVersion": ls_ver,
            "host": host,
            "verifiedAt": now_iso,
            "baselineRecordedAt": evidence["baselineRecordedAt"],
            "verifiedConversation": cid,
            "baselineStepIndex": evidence["baselineStepIndex"],
            "baselineFileSize": evidence["baselineFileSize"],
            "baselinePrefixSha256": evidence["baselinePrefixSha256"],
            "verifiedStepIndex": evidence["verifiedStepIndex"],
            "verification": m1_reason,
            "baselineConsumed": True,
            "expectedDeltaTypes": expected_types,
            "enabled": True,
        }
        if args.dry_run:
            _emit_json({"ok": True, "dryRun": True, "verification": m1_reason, "entry": entry})
            return 0

        # Immediately consume the one-time baseline so it cannot be reused
        if isinstance(baseline_rec, dict):
            baseline_rec["consumed"] = True
            baseline_rec["consumedAt"] = now_iso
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
    if cid and not store.is_valid_conversation_id(cid):
        _emit_json({"ok": False, "error": f"Invalid single-segment cid: {cid}"})
        return 2
    if app_dir and app_dir not in discover.STANDARD_APP_DIRS:
        _emit_json({"ok": False, "error": f"Unsupported appDir: {app_dir}"})
        return 2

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
            reset_ts = time.time()
            ch_path = state_mod.channels_file_path(env)

            # Step 1: Durably disable all channels, clear/consume stale baselines, and persist
            # resetAt in channels.json FIRST, then immediately re-read from disk to verify.
            # If ANY step fails, abort non-zero WITHOUT backing up, clearing, or touching state.json!
            try:
                if os.path.exists(ch_path):
                    try:
                        ch_data = state_mod.load_channels(env)
                    except state_mod.ChannelsCorruptError:
                        ch_data = state_mod.default_channels()
                else:
                    ch_data = state_mod.default_channels()

                ch_data["resetAt"] = reset_ts
                channels_map = ch_data.get("channels")
                if not isinstance(channels_map, dict):
                    channels_map = {}
                    ch_data["channels"] = channels_map
                for app_k, ch_rec in list(channels_map.items()):
                    if isinstance(ch_rec, dict):
                        ch_rec["enabled"] = False
                        ch_rec["disabledReason"] = "state_corrupt_reset"
                        ch_rec["resetAt"] = reset_ts
                    else:
                        channels_map[app_k] = {
                            "channel": "acp",
                            "appDir": str(app_k),
                            "enabled": False,
                            "disabledReason": "state_corrupt_reset",
                            "resetAt": reset_ts,
                        }

                baselines_map = ch_data.get("baselines")
                if isinstance(baselines_map, dict):
                    for _, base_rec in baselines_map.items():
                        if isinstance(base_rec, dict):
                            base_rec["consumed"] = True
                            base_rec["consumedReason"] = "state_corrupt_reset"
                ch_data["baselines"] = {}

                state_mod.save_channels(ch_data, env)

                # Immediately re-read channels.json from disk and verify durable disable + resetAt
                verified_ch = state_mod.load_channels(env)
                v_reset_at = verified_ch.get("resetAt")
                if (
                    not isinstance(v_reset_at, (int, float))
                    or isinstance(v_reset_at, bool)
                    or not math.isfinite(float(v_reset_at))
                    or float(v_reset_at) <= 0.0
                    or abs(float(v_reset_at) - reset_ts) > 1e-3
                ):
                    raise RuntimeError("channels.json resetAt missing or mismatched after write")
                v_channels = verified_ch.get("channels")
                if not isinstance(v_channels, dict):
                    raise RuntimeError("channels.json channels map invalid after write")
                for app_k, ch_rec in v_channels.items():
                    if not isinstance(ch_rec, dict) or ch_rec.get("enabled") is not False:
                        raise RuntimeError(
                            f"channels.json channel {app_k!r} remained enabled after disable write"
                        )
                if verified_ch.get("baselines"):
                    raise RuntimeError("channels.json stale baselines remained after clear write")
            except (OSError, state_mod.ChannelsCorruptError, RuntimeError) as exc:
                _emit_json(
                    {
                        "ok": False,
                        "resetCorrupt": False,
                        "error": f"Refusing to reset state.json because disabling channels.json failed: {exc}",
                    }
                )
                return 1

            # Step 2: Only AFTER Step 1 succeeded and re-read verification passed, back up corrupt
            # state.json and write clean state.json carrying resetAt.
            st_path = state_mod.state_file_path(env)
            backup_path: str | None = None
            try:
                if os.path.exists(st_path):
                    ts_sec = int(datetime.now(timezone.utc).timestamp())
                    backup_path = f"{st_path}.corrupt.{ts_sec}"
                    if os.path.exists(backup_path):
                        backup_path = f"{st_path}.corrupt.{ts_sec}.{secrets.token_hex(4)}"
                    os.replace(st_path, backup_path)
                fresh = state_mod.default_state()
                fresh["resetAt"] = reset_ts
                state_mod.save_state(fresh, env)
            except OSError as exc:
                _emit_json(
                    {
                        "ok": False,
                        "resetCorrupt": False,
                        "channelsDisabled": True,
                        "resetAt": reset_ts,
                        "error": f"Channels disabled, but resetting state.json failed: {exc}",
                    }
                )
                return 1

            _emit_json(
                {
                    "ok": True,
                    "resetCorrupt": True,
                    "backupPath": backup_path,
                    "dedupCleared": True,
                    "channelsDisabled": True,
                    "requiresM1Baseline": True,
                    "resetAt": reset_ts,
                }
            )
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
                rec["resolvedAt"] = time.time()
                state_mod.update_dedup_entry(
                    state,
                    key,
                    status="resolved",
                    last_step_index=rec.get("lastStepIndex"),
                    attempted_at=rec.get("attemptedAt"),
                    channel=str(rec.get("channel") or "acp"),
                )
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
    except Exception:
        agy_error = "agy_discovery_error"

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
            state_obj["channelHealth"]["acp"] = {
                "consecutiveErrors": 0,
                "disabled": True,
                "reason": "channel_health_corrupt",
            }

    channels_status = "missing"
    channels_obj: dict[str, Any] = state_mod.default_channels()
    ch_path = state_mod.channels_file_path(env)
    if os.path.exists(ch_path):
        try:
            channels_obj = state_mod.load_channels(env)
            channels_status = "ok"
        except state_mod.ChannelsCorruptError:
            channels_status = "corrupt"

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
        )
        rows = store.query_store_candidates(st, timeout=1.0, environ=env, log_enabled=False)
        above_threshold = 0
        for row in rows:
            if not store.is_valid_conversation_id(row.conversation_id):
                continue
            try:
                tx = store.transcript_path_for(row.store_root, row.conversation_id)
            except ValueError:
                continue
            ok_tx, _ = store.is_transcript_within_store(row.store_root, row.conversation_id, tx)
            if not ok_tx:
                continue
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

    sanitized_health: dict[str, Any] = {}
    raw_health = state_obj.get("channelHealth")
    if isinstance(raw_health, dict):
        for ch_name, ch_rec in raw_health.items():
            if isinstance(ch_rec, dict):
                sanitized_health[ch_name] = {
                    "consecutiveErrors": int(ch_rec.get("consecutiveErrors", 0))
                    if isinstance(ch_rec.get("consecutiveErrors"), int)
                    and not isinstance(ch_rec.get("consecutiveErrors"), bool)
                    else 0,
                    "disabled": bool(ch_rec.get("disabled", True)),
                    "reason": channels.sanitize_error_reason(ch_rec.get("reason", "")),
                }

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
        "channelHealth": sanitized_health,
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
