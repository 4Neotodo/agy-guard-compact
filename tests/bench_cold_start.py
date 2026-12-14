"""G9 standalone cold-start latency benchmark for PreToolUse hook (30x2 + warm-up).

Runs completely isolated under a temporary directory with AGC_TEST_MODE=1 (never writes
outside %TEMP% or touches real ~/.gemini / %LOCALAPPDATA%). Enforces the CI budget
p95 <= 400.0 ms on both launch paths without loosening the budget.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

DEFAULT_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CI_BUDGET_MS = 400.0
LOCAL_TARGET_DIRECT_MS = 150.0
LOCAL_TARGET_CMD_MS = 180.0


def _build_isolated_env(tmp_root: str) -> tuple[dict[str, str], str]:
    ws_dir = os.path.join(tmp_root, "workspace")
    os.makedirs(ws_dir, exist_ok=True)
    env = dict(os.environ)
    env["AGC_TEST_MODE"] = "1"
    env["AGC_GEMINI_DIR"] = os.path.join(tmp_root, "fake_gemini")
    env["AGC_STATE_DIR"] = os.path.join(tmp_root, "fake_state")
    env["AGC_LOG_DIR"] = os.path.join(tmp_root, "fake_logs")
    env["AGC_DATA_DIR"] = os.path.join(tmp_root, "fake_data")
    env["AGC_CONFIG_PATH"] = os.path.join(tmp_root, "fake_config.json")
    env["LOCALAPPDATA"] = os.path.join(tmp_root, "fake_localappdata")
    env["AGC_DEBUG_PAYLOAD"] = "0"
    return env, ws_dir


def _run_once(
    args: list[str] | str,
    *,
    payload_bytes: bytes,
    cwd: str,
    env: dict[str, str],
) -> float:
    t0 = time.perf_counter()
    proc = subprocess.run(
        args,
        input=payload_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        timeout=10.0,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace")
        raise RuntimeError(f"Non-zero exit {proc.returncode}: {err}")
    if proc.stdout != b"":
        raise RuntimeError(f"Expected 0-byte stdout, got {len(proc.stdout)} bytes")
    if proc.stderr != b"":
        raise RuntimeError(
            f"Expected empty stderr, got: {proc.stderr.decode('utf-8', 'replace')}"
        )
    return elapsed_ms


def _measure_path(
    args: list[str] | str,
    *,
    payload_bytes: bytes,
    cwd: str,
    env: dict[str, str],
    warmup: int,
    samples: int,
) -> dict[str, float | int]:
    for _ in range(warmup):
        _run_once(args, payload_bytes=payload_bytes, cwd=cwd, env=env)
    times_ms = [
        _run_once(args, payload_bytes=payload_bytes, cwd=cwd, env=env)
        for _ in range(samples)
    ]
    times_ms.sort()
    n = len(times_ms)
    return {
        "warmup": warmup,
        "samples": n,
        "min_ms": round(times_ms[0], 1),
        "p50_ms": round(times_ms[n // 2], 1),
        "p95_ms": round(times_ms[min(n - 1, int(n * 0.95))], 1),
        "max_ms": round(times_ms[-1], 1),
    }


def _profile_importtime(
    pre_tool_script: str,
    *,
    payload_bytes: bytes,
    cwd: str,
    env: dict[str, str],
) -> dict[str, object]:
    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "importtime", pre_tool_script],
        input=payload_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        timeout=10.0,
        check=False,
    )
    if proc.returncode != 0 or proc.stdout != b"":
        raise RuntimeError(
            f"importtime probe failed: rc={proc.returncode}, stdout={len(proc.stdout)}B"
        )
    modules: list[tuple[str, int, int]] = []
    for line in proc.stderr.decode("utf-8", "replace").splitlines():
        if not line.startswith("import time:"):
            continue
        parts = line.split("|")
        if len(parts) != 3:
            continue
        try:
            self_us = int(parts[0].replace("import time:", "").strip())
            cum_us = int(parts[1].strip())
        except ValueError:
            continue
        mod = parts[2].strip()
        modules.append((mod, self_us, cum_us))
    total_self_ms = round(sum(x[1] for x in modules) / 1000.0, 2)
    agc_mods = sorted(m for m, _, _ in modules if m == "agc" or m.startswith("agc."))
    heavy_mods = sorted(
        m
        for m, _, _ in modules
        if m in {"json", "re", "enum", "functools", "collections", "pathlib", "urllib", "logging", "sqlite3", "subprocess", "shlex", "ctypes", "base64"}
    )
    return {
        "module_count": len(modules),
        "total_import_self_ms": total_self_ms,
        "agc_modules": agc_mods,
        "heavy_stdlib_modules": heavy_mods,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="G9 standalone isolated cold-start benchmark for hooks/pre_tool.py"
    )
    parser.add_argument("--repo-root", default=DEFAULT_REPO_ROOT, help="Repository root to benchmark")
    parser.add_argument("--warmup", type=int, default=3, help="Warm-up runs per launch path")
    parser.add_argument("--samples", type=int, default=30, help="Measured runs per launch path")
    parser.add_argument(
        "--budget-ms",
        type=float,
        default=CI_BUDGET_MS,
        help="Hard CI p95 budget in ms (default: 400.0)",
    )
    parser.add_argument("--importtime", action="store_true", help="Include -X importtime summary")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)

    repo_root = os.path.abspath(args.repo_root)
    pre_tool_script = os.path.join(repo_root, "hooks", "pre_tool.py")
    if not os.path.isfile(pre_tool_script):
        raise FileNotFoundError(f"Missing hook script: {pre_tool_script}")

    with tempfile.TemporaryDirectory(prefix="agc_g9_bench_") as tmp_root:
        env, ws_dir = _build_isolated_env(tmp_root)
        payload_bytes = json.dumps(
            {
                "toolName": "run_command",
                "toolInput": {"CommandLine": "git status"},
                "cwd": ws_dir,
                "workspacePaths": [ws_dir],
            }
        ).encode("utf-8")

        direct_stats = _measure_path(
            [sys.executable, "-I", "-B", pre_tool_script],
            payload_bytes=payload_bytes,
            cwd=tmp_root,
            env=env,
            warmup=args.warmup,
            samples=args.samples,
        )
        cmd_line = f'cmd /s /c ""{sys.executable}" -I -B hooks\\pre_tool.py"'
        cmd_stats = _measure_path(
            cmd_line,
            payload_bytes=payload_bytes,
            cwd=repo_root,
            env=env,
            warmup=args.warmup,
            samples=args.samples,
        )
        import_stats = (
            _profile_importtime(
                pre_tool_script,
                payload_bytes=payload_bytes,
                cwd=tmp_root,
                env=env,
            )
            if args.importtime
            else None
        )

    direct_pass = float(direct_stats["p95_ms"]) <= args.budget_ms
    cmd_pass = float(cmd_stats["p95_ms"]) <= args.budget_ms
    overall_pass = direct_pass and cmd_pass

    report: dict[str, object] = {
        "gate": "G9",
        "repo_root": repo_root,
        "budget_ms": args.budget_ms,
        "local_target_direct_ms": LOCAL_TARGET_DIRECT_MS,
        "local_target_cmd_ms": LOCAL_TARGET_CMD_MS,
        "direct": direct_stats,
        "cmd": cmd_stats,
        "direct_pass": direct_pass,
        "cmd_pass": cmd_pass,
        "pass": overall_pass,
    }
    if import_stats is not None:
        report["importtime"] = import_stats

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        d_warn = (
            " [WARN > local target 150ms]"
            if float(direct_stats["p95_ms"]) > LOCAL_TARGET_DIRECT_MS
            else ""
        )
        c_warn = (
            " [WARN > local target 180ms]"
            if float(cmd_stats["p95_ms"]) > LOCAL_TARGET_CMD_MS
            else ""
        )
        print(
            f"[G9] direct python -I -B (warmup={args.warmup}, n={args.samples}): "
            f"min={direct_stats['min_ms']:.1f}ms p50={direct_stats['p50_ms']:.1f}ms "
            f"p95={direct_stats['p95_ms']:.1f}ms max={direct_stats['max_ms']:.1f}ms "
            f"(local<={LOCAL_TARGET_DIRECT_MS:.0f}ms, ci<={args.budget_ms:.0f}ms){d_warn}"
        )
        print(
            f"[G9] cmd /s /c (warmup={args.warmup}, n={args.samples}): "
            f"min={cmd_stats['min_ms']:.1f}ms p50={cmd_stats['p50_ms']:.1f}ms "
            f"p95={cmd_stats['p95_ms']:.1f}ms max={cmd_stats['max_ms']:.1f}ms "
            f"(local<={LOCAL_TARGET_CMD_MS:.0f}ms, ci<={args.budget_ms:.0f}ms){c_warn}"
        )
        if import_stats is not None:
            print(
                f"[G9] importtime: modules={import_stats['module_count']} "
                f"total_self={import_stats['total_import_self_ms']}ms "
                f"agc={import_stats['agc_modules']} heavy={import_stats['heavy_stdlib_modules']}"
            )
        print(f"[G9] verdict: {'PASS' if overall_pass else 'FAIL'}")

    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
