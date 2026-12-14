"""Plugin enablement resolution decoupled from conversation storage roots.

Checks:
1. AGC_DISABLE_COMPACT=1 kill switch.
2. Logical canonical path check (abspath + normpath + normcase; no realpath so
   Windows directory junctions remain compatible) verifying plugin_root is inside
   <config_gemini_dir>\\config\\plugins\\.
3. config.json (utf-8-sig) -> plugins[<dir_name>].enabled (distinguishing false,
   missing key -> enabled, non-bool -> skip).
4. Fallback when no entry in config.json -> case-insensitive plugin.json 'disabled'.
"""

from __future__ import annotations

import json
import ntpath
import os

from agc.common import env as agc_env
from agc.common import log as agc_log
from agc.common import winpath


def _default_plugin_root() -> str:
    return ntpath.dirname(ntpath.dirname(ntpath.dirname(ntpath.abspath(__file__))))


def _logical_norm(path: str) -> str:
    return ntpath.normcase(ntpath.normpath(ntpath.abspath(path)))


def _find_plugin_manifest(plugin_root: str) -> str | None:
    try:
        entries = os.listdir(plugin_root)
    except OSError:
        return None
    for name in entries:
        if name.lower() == "plugin.json":
            cand = ntpath.join(plugin_root, name)
            if os.path.isfile(cand):
                return cand
    return None


def _locate_config_json(config_gemini_dir: str) -> str | None:
    primary = ntpath.join(config_gemini_dir, "config", "config.json")
    if os.path.exists(primary):
        return primary
    secondary = ntpath.join(config_gemini_dir, "config.json")
    if os.path.exists(secondary):
        return secondary
    return None


def is_compact_enabled(
    plugin_root: str | None = None,
    environ: dict[str, str] | None = None,
    *,
    log_enabled: bool = True,
) -> tuple[bool, str]:
    """Return (enabled, reason) for Module B compaction."""
    env = os.environ if environ is None else environ
    logger = agc_log.get_logger("compact.enabled", env) if log_enabled else None

    if agc_env.bool_env("AGC_DISABLE_COMPACT", False, env):
        return False, "disabled_by_env"

    try:
        config_gemini_dir = agc_env.gemini_dir(env)
    except Exception as exc:
        if logger:
            logger.warning("Failed to resolve config gemini_dir: %s", exc)
        return False, "gemini_dir_error"

    raw_root = (
        plugin_root
        if isinstance(plugin_root, str) and plugin_root.strip()
        else agc_env.str_env("PLUGIN_ROOT", "", env)
    )
    resolved_root = raw_root.strip() if raw_root else _default_plugin_root()

    if not os.path.isdir(resolved_root):
        if logger:
            logger.warning("Plugin directory missing: %s", resolved_root)
        return False, "plugin_dir_missing"

    # Logical canonical comparison (no realpath, compatible with directory junctions)
    logical_plugin = _logical_norm(resolved_root)
    logical_plugins_root = _logical_norm(ntpath.join(config_gemini_dir, "config", "plugins"))

    if not (
        winpath.is_within(logical_plugin, logical_plugins_root)
        and not winpath.is_same_path(logical_plugin, logical_plugins_root)
    ):
        if logger:
            logger.info(
                "Skipping compaction: plugin root outside config/plugins (%s)",
                resolved_root,
            )
        return False, "plugin_outside_config_plugins"

    dir_name = agc_env.str_env("AGC_PLUGIN_DIR_NAME", "", env)
    if not dir_name:
        dir_name = ntpath.basename(ntpath.normpath(ntpath.abspath(resolved_root)))

    config_path = _locate_config_json(config_gemini_dir)
    if config_path is not None:
        try:
            with open(config_path, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
        except (OSError, ValueError) as exc:
            if logger:
                logger.warning("Failed to read/parse config.json: %s", exc)
            return False, "config_invalid"

        if not isinstance(cfg, dict):
            if logger:
                logger.warning("Invalid config.json top-level type")
            return False, "config_invalid"

        plugins_map = cfg.get("plugins")
        if plugins_map is not None:
            if not isinstance(plugins_map, dict):
                if logger:
                    logger.warning("Invalid plugins field in config.json")
                return False, "config_invalid_plugins_type"

            entry = None
            found_entry = False
            if dir_name in plugins_map:
                entry = plugins_map[dir_name]
                found_entry = True
            else:
                target_lower = dir_name.lower()
                for k, v in plugins_map.items():
                    if isinstance(k, str) and k.lower() == target_lower:
                        entry = v
                        found_entry = True
                        break

            if found_entry:
                if not isinstance(entry, dict):
                    if logger:
                        logger.warning("Invalid plugin entry type in config.json for %s", dir_name)
                    return False, "config_invalid_entry_type"
                if "enabled" not in entry:
                    return True, "enabled_in_config_default"
                enabled_val = entry["enabled"]
                if not isinstance(enabled_val, bool):
                    if logger:
                        logger.warning(
                            "Non-boolean enabled flag in config.json for %s", dir_name
                        )
                    return False, "config_invalid_enabled_type"
                if enabled_val is False:
                    return False, "disabled_in_config"
                return True, "enabled_in_config"

    # Fallback: plugin.json (case-insensitive)
    manifest_path = _find_plugin_manifest(resolved_root)
    if manifest_path is None:
        if logger:
            logger.warning("plugin.json missing in plugin directory: %s", resolved_root)
        return False, "plugin_manifest_missing"

    try:
        with open(manifest_path, "r", encoding="utf-8-sig") as f:
            manifest = json.load(f)
    except (OSError, ValueError) as exc:
        if logger:
            logger.warning("Failed to read/parse plugin.json: %s", exc)
        return False, "plugin_manifest_invalid"

    if not isinstance(manifest, dict):
        if logger:
            logger.warning("Invalid plugin.json top-level type")
        return False, "plugin_manifest_invalid"

    if "disabled" not in manifest:
        return True, "enabled_by_default"

    disabled_val = manifest["disabled"]
    if not isinstance(disabled_val, bool):
        if logger:
            logger.warning("Non-boolean disabled flag in plugin.json")
        return False, "plugin_manifest_invalid_disabled_type"

    if disabled_val is True:
        return False, "disabled_in_plugin_manifest"
    return True, "enabled_in_plugin_manifest"


# Canonical alias referenced by final_send_gate and external callers.
is_plugin_enabled = is_compact_enabled
